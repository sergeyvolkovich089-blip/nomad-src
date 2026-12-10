//! Realtek RTL8111/8168 (and the 8161/8136 family members that share
//! its descriptor format) — the gigabit card on most desktop boards.
//!
//! The descriptor is 16 bytes: `opts1` (OWN, EOR, FS, LS, length),
//! `opts2`, the 64-bit buffer address. The device walks each ring
//! from entry 0 and wraps at the entry marked EOR; a descriptor it
//! does not own stops it. Completion is in order, so tokens are ring
//! indices as in the e1000 module.
//!
//! The bring-up is the minimal one Linux's r8169 shares across chip
//! versions, plus the pieces later parts (8168g and newer, XID ≥
//! 0x4c0 — the 8111H in most Ryzen boards is 0x541) cannot receive
//! without: leave OOB mode, open the RXDV gate, wake the PHY through
//! the OCP window. Per-version PHY parameter patches and firmware are
//! not applied; the PHY's own defaults have to carry the link.

use crate::dispatch::NicDevice;
use crate::pcinic::{wait_for, DescRing, DmaAddr, Regs};

pub const RING: usize = 16;
pub const DESC: usize = 16;
/// The receive buffer the device may fill (one slot, no splitting).
pub const RX_BUF: usize = 2048;

pub const IDS: &[(u16, u16)] = &[(0x10EC, 0x8168), (0x10EC, 0x8161), (0x10EC, 0x8136), (0x10EC, 0x8111)];

const IDR0: usize = 0x00;
const MAR0: usize = 0x08;
const TNPDS: usize = 0x20;
const CHIP_CMD: usize = 0x37;
const TPPOLL: usize = 0x38;
const INTR_MASK: usize = 0x3C;
const INTR_STATUS: usize = 0x3E;
const TX_CONFIG: usize = 0x40;
const RX_CONFIG: usize = 0x44;
const CFG9346: usize = 0x50;
const PHYAR: usize = 0x60;
const PHY_STATUS: usize = 0x6C;
const PMCH: usize = 0x6F;
const OCPDR: usize = 0xB0;
const GPHY_OCP: usize = 0xB8;
const MCU: usize = 0xD3;
const RX_MAX_SIZE: usize = 0xDA;
const CPLUS_CMD: usize = 0xE0;
const RDSAR: usize = 0xE4;
const MAX_TX_PACKET: usize = 0xEC;
const MISC: usize = 0xF0;

const CMD_RESET: u8 = 1 << 4;
const CMD_RX_EN: u8 = 1 << 3;
const CMD_TX_EN: u8 = 1 << 2;
const TPPOLL_NPQ: u8 = 1 << 6;
const CFG_UNLOCK: u8 = 0xC0;
const OCP_FLAG: u32 = 1 << 31;
const MCU_NOW_IS_OOB: u8 = 1 << 7;
const MISC_RXDV_GATED: u32 = 1 << 19;
const TXCFG_EMPTY: u32 = 1 << 11;
const TXCFG_AUTO_FIFO: u32 = 1 << 7;

const ACCEPT_MY_PHYS: u32 = 1 << 1;
const ACCEPT_MULTICAST: u32 = 1 << 2;
const ACCEPT_BROADCAST: u32 = 1 << 3;

const INT_ROK: u16 = 1 << 0;
const INT_RER: u16 = 1 << 1;
const INT_TOK: u16 = 1 << 2;
const INT_TER: u16 = 1 << 3;
const INT_RDU: u16 = 1 << 4;
const INT_LINK: u16 = 1 << 5;
const INT_FOVW: u16 = 1 << 6;

const OWN: u32 = 1 << 31;
const EOR: u32 = 1 << 30;
const FS: u32 = 1 << 29;
const LS: u32 = 1 << 28;
const RX_RES: u32 = 1 << 21;
const LEN_MASK: u32 = 0x3FFF;

/// The OCP address of the standard PHY register page.
const OCP_STD_PHY: u32 = 0xA400;
const MII_BMCR: u32 = 0;
const BMCR_ANENABLE: u32 = 1 << 12;
const BMCR_ANRESTART: u32 = 1 << 9;

/// The chip's XID (TxConfig bits 30:20, the version word r8169 keys on).
pub fn xid(tx_config: u32) -> u32 {
    (tx_config >> 20) & 0x7CF
}

/// 8168g and later: OCP PHY access, RXDV gate, OOB mode.
pub fn is_g_or_later(xid: u32) -> bool {
    xid >= 0x4C0
}

pub struct Rtl8168<R: Regs, A: DmaAddr> {
    regs: R,
    dma: A,
    rx: DescRing,
    tx: DescRing,
    rx_head: usize,
    rx_tail: usize,
    tx_head: usize,
    tx_tail: usize,
    mac: [u8; 6],
    pub xid: u32,
}

impl<R: Regs, A: DmaAddr> Rtl8168<R, A> {
    pub fn new(mut regs: R, dma: A, rx: DescRing, tx: DescRing) -> Result<Self, &'static str> {
        if rx.count != RING || tx.count != RING {
            return Err("ring size");
        }
        let xid = xid(regs.r32(TX_CONFIG));
        if xid == 0x7CF {
            return Err("no chip (all-ones TxConfig)");
        }
        let late = is_g_or_later(xid);
        regs.w16(INTR_MASK, 0);
        regs.w16(INTR_STATUS, 0xFFFF);

        if late {
            // Out of OOB (firmware-managed) mode, the RX path gated
            // while the MAC settles.
            let misc = regs.r32(MISC);
            regs.w32(MISC, misc | MISC_RXDV_GATED);
            wait_for(5_000, || regs.r32(TX_CONFIG) & TXCFG_EMPTY != 0);
            let cmd = regs.r8(CHIP_CMD);
            regs.w8(CHIP_CMD, cmd & !(CMD_RX_EN | CMD_TX_EN));
            let mcu = regs.r8(MCU);
            regs.w8(MCU, mcu & !MCU_NOW_IS_OOB);
            mac_ocp_modify(&mut regs, 0xE8DE, 1 << 14, 0);
            wait_ll_fifo(&mut regs);
            mac_ocp_modify(&mut regs, 0xE8DE, 0, 1 << 15);
            wait_ll_fifo(&mut regs);
            // PLL power up.
            let pmch = regs.r8(PMCH);
            regs.w8(PMCH, pmch | 0xC0);
        }

        regs.w8(CHIP_CMD, CMD_RESET);
        if !wait_for(100_000, || regs.r8(CHIP_CMD) & CMD_RESET == 0) {
            return Err("reset stuck");
        }

        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            *b = regs.r8(IDR0 + i);
        }
        if mac == [0; 6] || mac == [0xFF; 6] {
            return Err("no MAC address");
        }

        // The PHY: out of power-down, autonegotiation restarted.
        phy_write(&mut regs, late, MII_BMCR, BMCR_ANENABLE | BMCR_ANRESTART);

        rx.clear();
        tx.clear();
        regs.w8(CFG9346, CFG_UNLOCK);
        let cp = regs.r16(CPLUS_CMD);
        // No VLAN de-tagging, no checksum offload: frames arrive whole.
        regs.w16(CPLUS_CMD, cp & !(1 << 6 | 1 << 5));
        regs.w16(RX_MAX_SIZE, RX_BUF as u16);
        regs.w8(MAX_TX_PACKET, 0x3F);
        regs.w32(TNPDS, tx.iova as u32);
        regs.w32(TNPDS + 4, (tx.iova >> 32) as u32);
        regs.w32(RDSAR, rx.iova as u32);
        regs.w32(RDSAR + 4, (rx.iova >> 32) as u32);
        regs.w32(MAR0, u32::MAX);
        regs.w32(MAR0 + 4, u32::MAX);
        let (rx_cfg, tx_cfg) = configs(late);
        regs.w32(TX_CONFIG, tx_cfg);
        regs.w32(RX_CONFIG, rx_cfg);
        if late {
            let misc = regs.r32(MISC);
            regs.w32(MISC, misc & !MISC_RXDV_GATED);
        }
        regs.w8(CHIP_CMD, CMD_RX_EN | CMD_TX_EN);
        // Some versions latch the configs only with the engines on.
        regs.w32(TX_CONFIG, tx_cfg);
        regs.w32(RX_CONFIG, rx_cfg);
        regs.w8(CFG9346, 0);
        Ok(Self { regs, dma, rx, tx, rx_head: 0, rx_tail: 0, tx_head: 0, tx_tail: 0, mac, xid })
    }

    pub fn enable_irqs(&mut self) {
        self.regs.w16(INTR_STATUS, 0xFFFF);
        self.regs.w16(INTR_MASK, INT_ROK | INT_RER | INT_TOK | INT_TER | INT_RDU | INT_LINK | INT_FOVW);
    }

    pub fn link_up(&self) -> bool {
        self.regs.r8(PHY_STATUS) & 2 != 0
    }
}

/// `(RxConfig, TxConfig)` for the chip generation, accept bits
/// included (own MAC, broadcast, multicast).
fn configs(late: bool) -> (u32, u32) {
    let accept = ACCEPT_MY_PHYS | ACCEPT_BROADCAST | ACCEPT_MULTICAST;
    let dma_burst = 7 << 8;
    if late {
        // RX128_INT_EN | RX_MULTI_EN | burst | RX_EARLY_OFF.
        (1 << 15 | 1 << 14 | dma_burst | 1 << 11 | accept, 3 << 24 | dma_burst | TXCFG_AUTO_FIFO)
    } else {
        // No FIFO threshold, unlimited burst.
        (7 << 13 | dma_burst | accept, 3 << 24 | dma_burst)
    }
}

fn mac_ocp_read<R: Regs>(regs: &mut R, reg: u32) -> u32 {
    regs.w32(OCPDR, reg << 15);
    regs.r32(OCPDR)
}

fn mac_ocp_modify<R: Regs>(regs: &mut R, reg: u32, clear: u32, set: u32) {
    let v = mac_ocp_read(regs, reg) & 0xFFFF;
    regs.w32(OCPDR, OCP_FLAG | reg << 15 | ((v & !clear) | set) & 0xFFFF);
}

fn wait_ll_fifo<R: Regs>(regs: &mut R) {
    wait_for(5_000, || mac_ocp_read(regs, 0xE8DE) & (1 << 9) != 0);
}

/// One PHY register write: the OCP window on 8168g+, PHYAR before.
fn phy_write<R: Regs>(regs: &mut R, late: bool, reg: u32, value: u32) {
    if late {
        let addr = OCP_STD_PHY + reg * 2;
        regs.w32(GPHY_OCP, OCP_FLAG | addr << 15 | value & 0xFFFF);
        wait_for(5_000, || regs.r32(GPHY_OCP) & OCP_FLAG == 0);
    } else {
        regs.w32(PHYAR, OCP_FLAG | (reg & 0x1F) << 16 | value & 0xFFFF);
        wait_for(5_000, || regs.r32(PHYAR) & OCP_FLAG == 0);
    }
}

#[inline]
fn next(i: usize) -> usize {
    (i + 1) % RING
}

#[inline]
fn eor(i: usize) -> u32 {
    if i == RING - 1 { EOR } else { 0 }
}

impl<R: Regs, A: DmaAddr> NicDevice for Rtl8168<R, A> {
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
        if buf.is_empty() || buf.len() > LEN_MASK as usize {
            return Err(false);
        }
        let iova = self.dma.iova(buf.as_ptr()).ok_or(false)?;
        let i = self.tx_tail;
        self.tx.w64(i, 8, iova);
        self.tx.w32(i, 4, 0);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        self.tx.w32(i, 0, OWN | eor(i) | FS | LS | buf.len() as u32);
        self.tx_tail = next(i);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.regs.w8(TPPOLL, TPPOLL_NPQ);
        Ok(i as u16)
    }

    fn tx_poll(&mut self) -> Option<u16> {
        if self.tx_head != self.tx_tail && self.tx.r32(self.tx_head, 0) & OWN == 0 {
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
        if buf.len() < RX_BUF {
            return Err(false);
        }
        let iova = self.dma.iova(buf.as_ptr()).ok_or(false)?;
        let i = self.rx_tail;
        self.rx.w64(i, 8, iova);
        self.rx.w32(i, 4, 0);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        self.rx.w32(i, 0, OWN | eor(i) | RX_BUF as u32);
        self.rx_tail = next(i);
        Ok(i as u16)
    }

    fn rx_poll(&mut self) -> Option<u16> {
        if self.rx_head != self.rx_tail && self.rx.r32(self.rx_head, 0) & OWN == 0 {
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
        let opts1 = self.rx.r32(i, 0);
        self.rx_head = next(i);
        let len = (opts1 & LEN_MASK) as usize;
        if opts1 & (FS | LS) != (FS | LS) || opts1 & RX_RES != 0 || len < 4 + 14 {
            return Ok((0, 0));
        }
        Ok((0, len - 4)) // the CRC rides at the end
    }

    fn irq_ack(&mut self) {
        let status = self.regs.r16(INTR_STATUS);
        if status != 0 && status != 0xFFFF {
            self.regs.w16(INTR_STATUS, status); // write-1-to-clear
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// Byte-addressed registers; CHIP_CMD.RST self-clears, ISR is RW1C.
    struct Fake(Vec<u8>);
    impl Fake {
        fn new(xid_word: u32) -> Self {
            let mut f = Fake(std::vec![0; 256]);
            f.0[IDR0..IDR0 + 6].copy_from_slice(&[0x00, 0xE0, 0x4C, 0x68, 0x01, 0x02]);
            f.0[TX_CONFIG..TX_CONFIG + 4].copy_from_slice(&(xid_word << 20 | TXCFG_EMPTY).to_le_bytes());
            f
        }
        fn get(&self, off: usize, n: usize) -> u32 {
            let mut b = [0u8; 4];
            b[..n].copy_from_slice(&self.0[off..off + n]);
            u32::from_le_bytes(b)
        }
        fn put(&mut self, off: usize, n: usize, v: u32) {
            let v = match off {
                CHIP_CMD => v & !(CMD_RESET as u32),
                INTR_STATUS => self.get(off, 2) & !v,
                // The OCP/PHY windows complete at once.
                GPHY_OCP | PHYAR => v & !OCP_FLAG,
                _ => v,
            };
            self.0[off..off + n].copy_from_slice(&v.to_le_bytes()[..n]);
        }
    }
    impl Regs for Fake {
        fn r8(&self, o: usize) -> u8 { self.get(o, 1) as u8 }
        fn r16(&self, o: usize) -> u16 { self.get(o, 2) as u16 }
        fn r32(&self, o: usize) -> u32 { self.get(o, 4) }
        fn w8(&mut self, o: usize, v: u8) { self.put(o, 1, v as u32) }
        fn w16(&mut self, o: usize, v: u16) { self.put(o, 2, v as u32) }
        fn w32(&mut self, o: usize, v: u32) {
            if o == OCPDR && v & OCP_FLAG == 0 {
                // A MAC OCP read: answer "LL FIFO ready".
                self.put(o, 4, 1 << 9);
            } else {
                self.put(o, 4, v)
            }
        }
    }
    struct Ident;
    impl DmaAddr for Ident {
        fn iova(&self, cpu: *const u8) -> Option<u64> { Some(cpu as u64) }
    }
    fn ring(mem: &mut Vec<u8>) -> DescRing {
        DescRing { cpu: mem.as_mut_ptr(), iova: mem.as_ptr() as u64, count: RING, stride: DESC }
    }

    #[test]
    fn xid_classifies_generations() {
        assert_eq!(xid(0x541 << 20), 0x541);
        assert!(is_g_or_later(0x541)); // 8111H
        assert!(is_g_or_later(0x4C0)); // 8168G
        assert!(!is_g_or_later(0x2C1)); // 8168E-VL
    }

    #[test]
    fn bring_up_8111h() {
        let (mut rx, mut tx) = (std::vec![0u8; RING * DESC], std::vec![0u8; RING * DESC]);
        let n = Rtl8168::new(Fake::new(0x541), Ident, ring(&mut rx), ring(&mut tx)).unwrap();
        assert_eq!(n.xid, 0x541);
        assert_eq!(n.mac(), [0x00, 0xE0, 0x4C, 0x68, 0x01, 0x02]);
        assert_eq!(n.regs.r8(CHIP_CMD), CMD_RX_EN | CMD_TX_EN);
        assert_eq!(n.regs.r32(RDSAR), rx.as_ptr() as u64 as u32);
        assert_eq!(n.regs.r32(MISC) & MISC_RXDV_GATED, 0, "RXDV gate open");
        assert_eq!(n.regs.r8(MCU) & MCU_NOW_IS_OOB, 0);
        assert_eq!(n.regs.r8(CFG9346), 0, "config locked again");
        let rx_cfg = n.regs.r32(RX_CONFIG);
        assert_eq!(rx_cfg & 0xE, ACCEPT_MY_PHYS | ACCEPT_BROADCAST | ACCEPT_MULTICAST);
    }

    #[test]
    fn all_ones_is_no_chip() {
        let mut f = Fake::new(0);
        f.0[TX_CONFIG..TX_CONFIG + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let (mut rx, mut tx) = (std::vec![0u8; RING * DESC], std::vec![0u8; RING * DESC]);
        assert!(Rtl8168::new(f, Ident, ring(&mut rx), ring(&mut tx)).is_err());
    }

    #[test]
    fn rx_hands_buffers_to_the_device_and_strips_crc() {
        let (mut rx, mut tx) = (std::vec![0u8; RING * DESC], std::vec![0u8; RING * DESC]);
        let mut n = Rtl8168::new(Fake::new(0x2C1), Ident, ring(&mut rx), ring(&mut tx)).unwrap();
        let mut a = std::vec![0u8; RX_BUF];
        let mut b = std::vec![0u8; RX_BUF];
        assert_eq!(n.rx_submit(&mut a), Ok(0));
        assert_eq!(n.rx_submit(&mut b), Ok(1));
        assert_eq!(n.rx.r32(0, 0), OWN | RX_BUF as u32);
        assert_eq!(n.rx_poll(), None, "still the device's");
        n.rx.w32(0, 0, FS | LS | 64);
        assert_eq!(n.rx_poll(), Some(0));
        assert_eq!(n.rx_complete(0, &mut a), Ok((0, 60)));
        n.rx.w32(1, 0, FS | LS | RX_RES | 64);
        assert_eq!(n.rx_complete(1, &mut b), Ok((0, 0)), "errored frame dropped");
    }

    #[test]
    fn last_descriptor_carries_eor() {
        let (mut rx, mut tx) = (std::vec![0u8; RING * DESC], std::vec![0u8; RING * DESC]);
        let mut n = Rtl8168::new(Fake::new(0x2C1), Ident, ring(&mut rx), ring(&mut tx)).unwrap();
        let pkt = std::vec![1u8; 60];
        for i in 0..RING - 1 {
            assert_eq!(n.tx_submit(&pkt), Ok(i as u16));
            n.tx.w32(i, 0, 0); // the device sent it
            assert_eq!(n.tx_poll(), Some(i as u16));
            n.tx_complete(i as u16, &pkt).unwrap();
        }
        assert_eq!(n.tx_submit(&pkt), Ok((RING - 1) as u16));
        assert_eq!(n.tx.r32(RING - 1, 0), OWN | EOR | FS | LS | 60);
        assert_eq!(n.regs.r8(TPPOLL), TPPOLL_NPQ);
    }

    #[test]
    fn irq_ack_clears_what_was_seen() {
        let (mut rx, mut tx) = (std::vec![0u8; RING * DESC], std::vec![0u8; RING * DESC]);
        let mut n = Rtl8168::new(Fake::new(0x2C1), Ident, ring(&mut rx), ring(&mut tx)).unwrap();
        n.regs.0[INTR_STATUS] = (INT_ROK | INT_TOK) as u8;
        n.irq_ack();
        assert_eq!(n.regs.r16(INTR_STATUS), 0);
    }
}
