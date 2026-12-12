//! Intel 8254x / 82574 (e1000, e1000e) with legacy descriptors.
//!
//! One RX and one TX ring of [`RING`] 16-byte descriptors. Tokens
//! are ring indices: the hardware completes in order, so the oldest
//! submitted descriptor is the only one `*_poll` ever answers.
//!
//! Covered: 82540EM (QEMU `-device e1000`), 82545EM, 82574L (QEMU
//! `-device e1000e`). The I217/I218/I219 "PCH" parts need the ME
//! handshake and PHY workarounds; they are not matched yet.

use crate::dispatch::NicDevice;
use crate::pcinic::{wait_for, DescRing, DmaAddr, Regs};

/// Descriptors per ring (RDLEN must be a multiple of 128 bytes).
pub const RING: usize = 16;
pub const DESC: usize = 16;

/// `vendor:device` pairs this module drives (the manifest lists the same).
pub const IDS: &[(u16, u16)] = &[(0x8086, 0x100E), (0x8086, 0x100F), (0x8086, 0x1011), (0x8086, 0x10D3)];

const CTRL: usize = 0x0000;
const STATUS: usize = 0x0008;
const EERD: usize = 0x0014;
const ICR: usize = 0x00C0;
const IMS: usize = 0x00D0;
const IMC: usize = 0x00D8;
const IVAR: usize = 0x00E4;
const RCTL: usize = 0x0100;
const TCTL: usize = 0x0400;
const TIPG: usize = 0x0410;
const RDBAL: usize = 0x2800;
const RDBAH: usize = 0x2804;
const RDLEN: usize = 0x2808;
const RDH: usize = 0x2810;
const RDT: usize = 0x2818;
const TDBAL: usize = 0x3800;
const TDBAH: usize = 0x3804;
const TDLEN: usize = 0x3808;
const TDH: usize = 0x3810;
const TDT: usize = 0x3818;
const MTA: usize = 0x5200;
const RAL0: usize = 0x5400;
const RAH0: usize = 0x5404;

const CTRL_ASDE: u32 = 1 << 5;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_LRST: u32 = 1 << 3;
const CTRL_ILOS: u32 = 1 << 7;
const CTRL_RST: u32 = 1 << 26;
const CTRL_VME: u32 = 1 << 30;
const CTRL_PHY_RST: u32 = 1 << 31;
const RAH_AV: u32 = 1 << 31;

const RCTL_EN: u32 = 1 << 1;
const RCTL_MPE: u32 = 1 << 4;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;

const INT_TXDW: u32 = 1 << 0;
const INT_LSC: u32 = 1 << 2;
const INT_RXDMT0: u32 = 1 << 4;
const INT_RXO: u32 = 1 << 6;
const INT_RXT0: u32 = 1 << 7;
/// 82574 in MSI-X mode: the receive queue, the transmit queue, the rest.
const INT_MSIX: u32 = 1 << 20 | 1 << 22 | 1 << 24;
/// 82574 `IVAR`: those three causes on vector 0, each marked valid.
const IVAR_ALL_ON_0: u32 = 0x8 | 0x8 << 8 | 0x8 << 16;

const TX_CMD_EOP: u32 = 1 << 24;
const TX_CMD_IFCS: u32 = 1 << 25;
const TX_CMD_RS: u32 = 1 << 27;
const STA_DD: u32 = 1;
const RX_STA_EOP: u32 = 1 << 1;

/// Which EEPROM read register layout the part speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eerd {
    /// 8254x: address at bit 8, done at bit 4.
    Classic,
    /// 82574 and later: address at bit 2, done at bit 1.
    Extended,
}

impl Eerd {
    pub fn of(device_id: u16) -> Self {
        if device_id == 0x10D3 { Eerd::Extended } else { Eerd::Classic }
    }
}

/// The driver state over one function.
pub struct E1000<R: Regs, A: DmaAddr> {
    regs: R,
    dma: A,
    rx: DescRing,
    tx: DescRing,
    rx_head: usize,
    rx_tail: usize,
    tx_head: usize,
    tx_tail: usize,
    mac: [u8; 6],
    eerd: Eerd,
}

impl<R: Regs, A: DmaAddr> E1000<R, A> {
    /// Resets the MAC and brings both rings up. `rx`/`tx` are zeroed
    /// DMA rings of [`RING`] entries. Interrupts are left masked
    /// until [`E1000::enable_irqs`].
    pub fn new(mut regs: R, dma: A, rx: DescRing, tx: DescRing, eerd: Eerd) -> Result<Self, &'static str> {
        if rx.count != RING || tx.count != RING {
            return Err("ring size");
        }
        regs.w32(IMC, u32::MAX);
        let ctrl = regs.r32(CTRL);
        regs.w32(CTRL, ctrl | CTRL_RST);
        // The reset self-clears within a few microseconds.
        if !wait_for(100_000, || regs.r32(CTRL) & CTRL_RST == 0) {
            return Err("reset stuck");
        }
        regs.w32(IMC, u32::MAX);
        let _ = regs.r32(ICR);
        let ctrl = regs.r32(CTRL);
        regs.w32(CTRL, (ctrl | CTRL_SLU | CTRL_ASDE) & !(CTRL_LRST | CTRL_ILOS | CTRL_VME | CTRL_PHY_RST));

        let mac = read_mac(&mut regs, eerd).ok_or("no MAC address")?;
        regs.w32(RAL0, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
        regs.w32(RAH0, u16::from_le_bytes([mac[4], mac[5]]) as u32 | RAH_AV);
        for i in 0..128 {
            regs.w32(MTA + i * 4, 0);
        }

        rx.clear();
        tx.clear();
        regs.w32(RDBAL, rx.iova as u32);
        regs.w32(RDBAH, (rx.iova >> 32) as u32);
        regs.w32(RDLEN, (RING * DESC) as u32);
        regs.w32(RDH, 0);
        regs.w32(RDT, 0);
        regs.w32(TDBAL, tx.iova as u32);
        regs.w32(TDBAH, (tx.iova >> 32) as u32);
        regs.w32(TDLEN, (RING * DESC) as u32);
        regs.w32(TDH, 0);
        regs.w32(TDT, 0);
        // 2048-byte buffers (BSIZE 00), broadcast + all multicast,
        // the CRC stripped.
        regs.w32(RCTL, RCTL_EN | RCTL_BAM | RCTL_MPE | RCTL_SECRC);
        // Collision threshold 15, collision distance 64 (full duplex).
        regs.w32(TCTL, TCTL_EN | TCTL_PSP | 0x0F << 4 | 0x40 << 12);
        regs.w32(TIPG, 10 | 8 << 10 | 6 << 20);
        Ok(Self { regs, dma, rx, tx, rx_head: 0, rx_tail: 0, tx_head: 0, tx_tail: 0, mac, eerd })
    }

    /// Unmasks the causes the driver services.
    pub fn enable_irqs(&mut self) {
        let mut causes = INT_RXT0 | INT_TXDW | INT_LSC | INT_RXO | INT_RXDMT0;
        if self.eerd == Eerd::Extended {
            // Without a valid IVAR entry an MSI-X 82574 rings for
            // nothing; the plain MSI and INTx modes ignore it.
            self.regs.w32(IVAR, IVAR_ALL_ON_0);
            causes |= INT_MSIX;
        }
        self.regs.w32(IMS, causes);
    }

    /// Link up (STATUS.LU).
    pub fn link_up(&self) -> bool {
        self.regs.r32(STATUS) & 2 != 0
    }
}

fn read_mac<R: Regs>(regs: &mut R, eerd: Eerd) -> Option<[u8; 6]> {
    // Firmware (or the EEPROM auto-load) usually filled RAR0.
    let ral = regs.r32(RAL0);
    let rah = regs.r32(RAH0);
    if rah & RAH_AV != 0 && (ral != 0 || rah & 0xFFFF != 0) {
        let l = ral.to_le_bytes();
        let h = (rah as u16).to_le_bytes();
        return Some([l[0], l[1], l[2], l[3], h[0], h[1]]);
    }
    let mut mac = [0u8; 6];
    for word in 0..3u32 {
        let (start, done) = match eerd {
            Eerd::Classic => (1 | word << 8, 1 << 4),
            Eerd::Extended => (1 | word << 2, 1 << 1),
        };
        regs.w32(EERD, start);
        let mut v = 0;
        if !wait_for(100_000, || {
            v = regs.r32(EERD);
            v & done != 0
        }) {
            return None;
        }
        let w = ((v >> 16) as u16).to_le_bytes();
        mac[word as usize * 2] = w[0];
        mac[word as usize * 2 + 1] = w[1];
    }
    if mac == [0; 6] || mac == [0xFF; 6] { None } else { Some(mac) }
}

#[inline]
fn next(i: usize) -> usize {
    (i + 1) % RING
}

impl<R: Regs, A: DmaAddr> NicDevice for E1000<R, A> {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn can_send(&self) -> bool {
        next(self.tx_tail) != self.tx_head
    }

    fn fill_header(&mut self, _buf: &mut [u8]) -> Result<usize, ()> {
        Ok(0)
    }

    fn tx_submit(&mut self, buf: &[u8]) -> Result<u16, bool> {
        if !self.can_send() {
            return Err(true);
        }
        let iova = self.dma.iova(buf.as_ptr()).ok_or(false)?;
        if buf.is_empty() || buf.len() > 16288 {
            return Err(false);
        }
        let i = self.tx_tail;
        self.tx.w64(i, 0, iova);
        self.tx.w32(i, 8, buf.len() as u32 | TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS);
        self.tx.w32(i, 12, 0);
        self.tx_tail = next(i);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.regs.w32(TDT, self.tx_tail as u32);
        Ok(i as u16)
    }

    fn tx_poll(&mut self) -> Option<u16> {
        if self.tx_head != self.tx_tail && self.tx.r32(self.tx_head, 12) & STA_DD != 0 {
            Some(self.tx_head as u16)
        } else {
            None
        }
    }

    fn tx_complete(&mut self, token: u16, buf: &[u8]) -> Result<usize, ()> {
        if token as usize != self.tx_head || self.tx_head == self.tx_tail {
            return Err(());
        }
        self.tx_head = next(self.tx_head);
        Ok(buf.len())
    }

    fn rx_submit(&mut self, buf: &mut [u8]) -> Result<u16, bool> {
        if next(self.rx_tail) == self.rx_head {
            return Err(true);
        }
        if buf.len() < 2048 {
            return Err(false);
        }
        let iova = self.dma.iova(buf.as_ptr()).ok_or(false)?;
        let i = self.rx_tail;
        self.rx.w64(i, 0, iova);
        self.rx.w32(i, 8, 0);
        self.rx.w32(i, 12, 0);
        self.rx_tail = next(i);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.regs.w32(RDT, self.rx_tail as u32);
        Ok(i as u16)
    }

    fn rx_poll(&mut self) -> Option<u16> {
        if self.rx_head != self.rx_tail && self.rx.r32(self.rx_head, 12) & STA_DD != 0 {
            Some(self.rx_head as u16)
        } else {
            None
        }
    }

    fn rx_complete(&mut self, token: u16, _buf: &mut [u8]) -> Result<(usize, usize), ()> {
        let i = token as usize;
        if i != self.rx_head || self.rx_head == self.rx_tail {
            return Err(());
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let len = (self.rx.r32(i, 8) & 0xFFFF) as usize;
        let sta = self.rx.r32(i, 12);
        let errors = (sta >> 8) & 0xFF;
        self.rx_head = next(i);
        // A frame split over buffers or flagged bad is dropped (the
        // slot is recycled by the caller).
        if sta & RX_STA_EOP == 0 || errors != 0 {
            return Ok((0, 0));
        }
        Ok((0, len))
    }

    fn irq_ack(&mut self) {
        // Reading clears the causes, except in MSI-X mode, where only
        // writing them back does.
        let causes = self.regs.r32(ICR);
        self.regs.w32(ICR, causes);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// A register file: plain memory, with CTRL.RST self-clearing.
    struct Fake(Vec<u32>);
    impl Regs for Fake {
        fn r8(&self, off: usize) -> u8 { self.0[off / 4] as u8 }
        fn r16(&self, off: usize) -> u16 { self.0[off / 4] as u16 }
        fn r32(&self, off: usize) -> u32 { self.0[off / 4] }
        fn w8(&mut self, off: usize, v: u8) { self.0[off / 4] = v as u32 }
        fn w16(&mut self, off: usize, v: u16) { self.0[off / 4] = v as u32 }
        fn w32(&mut self, off: usize, v: u32) {
            self.0[off / 4] = if off == CTRL { v & !CTRL_RST } else { v };
        }
    }
    struct Ident;
    impl DmaAddr for Ident {
        fn iova(&self, cpu: *const u8) -> Option<u64> { Some(cpu as u64) }
    }

    fn ring(mem: &mut Vec<u8>) -> DescRing {
        DescRing { cpu: mem.as_mut_ptr(), iova: mem.as_ptr() as u64, count: RING, stride: DESC }
    }

    fn nic(rx: &mut Vec<u8>, tx: &mut Vec<u8>) -> E1000<Fake, Ident> {
        let mut regs = Fake(std::vec![0; 0x6000 / 4]);
        regs.0[RAL0 / 4] = 0x5634_1252;
        regs.0[RAH0 / 4] = RAH_AV | 0x0078;
        E1000::new(regs, Ident, ring(rx), ring(tx), Eerd::Classic).unwrap()
    }

    #[test]
    fn bring_up_programs_rings_and_mac() {
        let (mut rx, mut tx) = (std::vec![0u8; RING * DESC], std::vec![0u8; RING * DESC]);
        let n = nic(&mut rx, &mut tx);
        assert_eq!(n.mac(), [0x52, 0x12, 0x34, 0x56, 0x78, 0x00]);
        assert_eq!(n.regs.r32(RDBAL), rx.as_ptr() as u64 as u32);
        assert_eq!(n.regs.r32(RDLEN), 256);
        assert_ne!(n.regs.r32(RCTL) & RCTL_EN, 0);
        assert_ne!(n.regs.r32(TCTL) & TCTL_EN, 0);
        assert_ne!(n.regs.r32(CTRL) & CTRL_SLU, 0);
    }

    #[test]
    fn mac_from_eeprom_when_rar_is_empty() {
        struct Eeprom(Fake);
        impl Regs for Eeprom {
            fn r8(&self, o: usize) -> u8 { self.0.r8(o) }
            fn r16(&self, o: usize) -> u16 { self.0.r16(o) }
            fn r32(&self, o: usize) -> u32 { self.0.r32(o) }
            fn w8(&mut self, o: usize, v: u8) { self.0.w8(o, v) }
            fn w16(&mut self, o: usize, v: u16) { self.0.w16(o, v) }
            fn w32(&mut self, o: usize, v: u32) {
                if o == EERD {
                    let word = [0x1152u32, 0x3322, 0x5544][(v >> 8 & 0xFF) as usize];
                    self.0.w32(o, word << 16 | 1 << 4);
                } else {
                    self.0.w32(o, v);
                }
            }
        }
        let mut r = Eeprom(Fake(std::vec![0; 0x6000 / 4]));
        assert_eq!(read_mac(&mut r, Eerd::Classic), Some([0x52, 0x11, 0x22, 0x33, 0x44, 0x55]));
    }

    #[test]
    fn rx_completes_in_order_and_drops_bad_frames() {
        let (mut rx, mut tx) = (std::vec![0u8; RING * DESC], std::vec![0u8; RING * DESC]);
        let mut n = nic(&mut rx, &mut tx);
        let mut a = std::vec![0u8; 2048];
        let mut b = std::vec![0u8; 2048];
        assert_eq!(n.rx_submit(&mut a), Ok(0));
        assert_eq!(n.rx_submit(&mut b), Ok(1));
        assert_eq!(n.regs.r32(RDT), 2);
        assert_eq!(n.rx_poll(), None);
        // The device writes back descriptor 0: 60 bytes, DD|EOP.
        n.rx.w32(0, 8, 60);
        n.rx.w32(0, 12, STA_DD | RX_STA_EOP);
        assert_eq!(n.rx_poll(), Some(0));
        assert_eq!(n.rx_complete(0, &mut a), Ok((0, 60)));
        // Descriptor 1: an RX error byte set.
        n.rx.w32(1, 8, 60);
        n.rx.w32(1, 12, STA_DD | RX_STA_EOP | 1 << 8);
        assert_eq!(n.rx_poll(), Some(1));
        assert_eq!(n.rx_complete(1, &mut b), Ok((0, 0)));
        assert_eq!(n.rx_poll(), None);
    }

    #[test]
    fn tx_rings_the_tail_and_reaps_on_dd() {
        let (mut rx, mut tx) = (std::vec![0u8; RING * DESC], std::vec![0u8; RING * DESC]);
        let mut n = nic(&mut rx, &mut tx);
        let pkt = std::vec![0xAAu8; 42];
        assert_eq!(n.tx_submit(&pkt), Ok(0));
        assert_eq!(n.regs.r32(TDT), 1);
        assert_eq!(n.tx.r32(0, 8) & 0xFFFF, 42);
        assert_eq!(n.tx_poll(), None);
        n.tx.w32(0, 12, STA_DD);
        assert_eq!(n.tx_poll(), Some(0));
        assert_eq!(n.tx_complete(0, &pkt), Ok(42));
        assert_eq!(n.tx_poll(), None);
    }

    #[test]
    fn tx_backpressure_at_ring_full() {
        let (mut rx, mut tx) = (std::vec![0u8; RING * DESC], std::vec![0u8; RING * DESC]);
        let mut n = nic(&mut rx, &mut tx);
        let pkt = std::vec![0u8; 60];
        for i in 0..RING - 1 {
            assert_eq!(n.tx_submit(&pkt), Ok(i as u16));
        }
        assert_eq!(n.tx_submit(&pkt), Err(true));
    }
}
