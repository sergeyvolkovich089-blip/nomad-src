//! Resetting a function (ROADMAP 7.18): FLR, a `D3hot → D0` cycle or a
//! Secondary Bus Reset on the parent bridge — the sequencing, with the
//! waits the PCI specs owe, and the config space put back afterwards.
//!
//! Decidable and host-tested: the composition root supplies the real
//! window and the clock. Nothing here is MMIO: a GPU that hung on its
//! own registers is reset from outside, through its config space,
//! which the card cannot refuse.
//!
//! What a reset takes away, and what this module gives back: `COMMAND`,
//! the six BARs, the expansion ROM address, the interrupt line. What
//! it does **not** restore — MSI/MSI-X programming, the PCIe device
//! control bits, any vendor state — is the driver's to reprogram: the
//! new instance (a respawn after a killed hang, or the same driver
//! after `DEV_OP_RESET`) runs its normal bring-up, as after power-on.

use ::pci::access::{REG_BAR0, REG_EXPANSION_ROM, REG_INTERRUPT};
use ::pci::cap;
use ::pci::ConfigWindow;

/// What kind of reset (the wire word of `DEV_OP_RESET`'s `aux`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetMode {
    /// PCIe Function Level Reset: the function alone.
    Flr,
    /// `D3hot → D0`: a soft power cycle (the PM capability).
    PowerCycle,
    /// Secondary Bus Reset on the parent bridge: every function below
    /// it resets — the caller asserts only this card's functions live
    /// there.
    BusReset,
}

impl ResetMode {
    pub const fn from_word(word: u64) -> Option<Self> {
        match word {
            1 => Some(Self::Flr),
            2 => Some(Self::PowerCycle),
            3 => Some(Self::BusReset),
            _ => None,
        }
    }
}

/// Why a reset did not happen (or did not finish).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetError {
    /// The function lacks what the mode needs (no FLR, no PM
    /// capability, no parent bridge for a bus reset, a non-bridge
    /// named as the parent).
    Unsupported,
    /// The function never answered again within the budget — a reset
    /// that left the card dark is reported, not hidden.
    NoReturn,
}

/// The function's address and its parent bridge's, for a bus reset.
#[derive(Clone, Copy, Debug)]
pub struct Target {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub parent: Option<(u8, u8, u8)>,
}

/// The executor Dev holds: resets one function with the real config
/// window and clock (the composition root's), or a scripted one in
/// tests. `info` names the function; the port finds its parent bridge
/// for a bus reset.
pub trait ResetPort {
    fn reset(&mut self, info: &::pci::FunctionInfo, mode: ResetMode) -> Result<(), ResetError>;
}

/// The bridge whose secondary bus is `bus`, searched over `buses` —
/// the parent a Secondary Bus Reset is aimed at. `None` for a root
/// complex integrated endpoint (nothing above it to pulse).
pub fn find_parent<W: ConfigWindow + ?Sized>(
    w: &W,
    buses: core::ops::RangeInclusive<u8>,
    bus: u8,
) -> Option<(u8, u8, u8)> {
    for b in buses {
        for d in 0..32u8 {
            for f in 0..8u8 {
                if w.read32(b, d, f, 0) & 0xFFFF == 0xFFFF {
                    if f == 0 {
                        break; // no function 0: no device here
                    }
                    continue;
                }
                if cap::is_bridge(w, b, d, f)
                    && (w.read32(b, d, f, ::pci::access::REG_BRIDGE_BUS_NUMBERS) >> 8) as u8 == bus
                {
                    return Some((b, d, f));
                }
            }
        }
    }
    None
}

/// FLR: 100 ms (PCIe §6.6.2); SBR: ≥ 1 ms asserted, then 100 ms; the
/// D3hot→D0 recovery: 10 ms (PCI-PM §5.4.1). The function must answer
/// again within [`RETURN_BUDGET_MS`], polled every [`POLL_MS`].
pub const FLR_WAIT_MS: u32 = 100;
pub const SBR_HOLD_MS: u32 = 2;
pub const SBR_WAIT_MS: u32 = 100;
pub const PM_WAIT_MS: u32 = 10;
pub const POLL_MS: u32 = 10;
pub const RETURN_BUDGET_MS: u32 = 1000;
/// How long outstanding transactions may drain before an FLR.
pub const DRAIN_BUDGET_MS: u32 = 100;

/// The words saved across the reset (dword offsets).
const SAVED: [u16; 9] = [
    0x0C, // cache line, latency, header type
    REG_BAR0,
    REG_BAR0 + 4,
    REG_BAR0 + 8,
    REG_BAR0 + 12,
    REG_BAR0 + 16,
    REG_BAR0 + 20,
    REG_EXPANSION_ROM,
    REG_INTERRUPT,
];

const COMMAND: u16 = 4;
const COMMAND_BUS_MASTER: u32 = 1 << 2;

/// Runs the reset. `sleep_ms` is the caller's clock (the waits are the
/// specs'; a host test records them).
pub fn reset_function<W: ConfigWindow + ?Sized>(
    w: &mut W,
    target: Target,
    mode: ResetMode,
    sleep_ms: &mut dyn FnMut(u32),
) -> Result<(), ResetError> {
    let Target { bus, device, function, parent } = target;
    // Refuse before touching anything: the mode's prerequisites.
    match mode {
        ResetMode::Flr if !cap::flr_capable(w, bus, device, function) => {
            return Err(ResetError::Unsupported)
        }
        ResetMode::PowerCycle if cap::power_state(w, bus, device, function).is_none() => {
            return Err(ResetError::Unsupported)
        }
        ResetMode::BusReset => {
            let Some((pb, pd, pf)) = parent else {
                return Err(ResetError::Unsupported);
            };
            if !cap::is_bridge(w, pb, pd, pf) {
                return Err(ResetError::Unsupported);
            }
        }
        _ => {}
    }

    // Save, then silence: no bus mastering while the card is reset.
    let command = w.read32(bus, device, function, COMMAND) & 0xFFFF;
    let mut saved = [0u32; SAVED.len()];
    for (slot, &reg) in saved.iter_mut().zip(SAVED.iter()) {
        *slot = w.read32(bus, device, function, reg);
    }
    w.write32(bus, device, function, COMMAND, command & !COMMAND_BUS_MASTER);

    match mode {
        ResetMode::Flr => {
            // Let outstanding non-posted requests drain first (§6.6.2).
            let mut waited = 0;
            while cap::transactions_pending(w, bus, device, function) && waited < DRAIN_BUDGET_MS {
                sleep_ms(POLL_MS);
                waited += POLL_MS;
            }
            cap::initiate_flr(w, bus, device, function);
            sleep_ms(FLR_WAIT_MS);
        }
        ResetMode::PowerCycle => {
            cap::set_power_state(w, bus, device, function, cap::PowerState::D3Hot);
            sleep_ms(PM_WAIT_MS);
            cap::set_power_state(w, bus, device, function, cap::PowerState::D0);
            sleep_ms(PM_WAIT_MS);
        }
        ResetMode::BusReset => {
            let (pb, pd, pf) = parent.unwrap_or((0, 0, 0));
            cap::secondary_bus_reset(w, pb, pd, pf, true);
            sleep_ms(SBR_HOLD_MS);
            cap::secondary_bus_reset(w, pb, pd, pf, false);
            sleep_ms(SBR_WAIT_MS);
        }
    }

    // The function must answer again (all-ones = still in reset).
    let mut waited = 0;
    while w.read32(bus, device, function, 0) & 0xFFFF == 0xFFFF {
        if waited >= RETURN_BUDGET_MS {
            return Err(ResetError::NoReturn);
        }
        sleep_ms(POLL_MS);
        waited += POLL_MS;
    }

    // Put the config space back: addresses first, `COMMAND` last (the
    // decoders switch on only once their windows are in place).
    for (&reg, &value) in SAVED.iter().zip(saved.iter()) {
        // The ROM decoder stays off: the captured copy is the only
        // reader (`crate::vbios`).
        let value = if reg == REG_EXPANSION_ROM { value & !1 } else { value };
        w.write32(bus, device, function, reg, value);
    }
    w.write32(bus, device, function, COMMAND, command);
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// A function with a PM cap at 0x40 and a PCIe cap at 0x50, that
    /// "resets" (forgets its BARs and command, goes dark for a while)
    /// when FLR / D3→D0 / its parent's SBR happens.
    struct Card {
        regs: [u32; 64],
        parent_ctl: u32,
        dark_polls: u32,
        flr_capable: bool,
        resets: u32,
        writes: Vec<(u8, u16, u32)>,
        pending_polls: u32,
    }

    const FN: (u8, u8, u8) = (3, 0, 0);
    const PARENT: (u8, u8, u8) = (2, 0, 0);

    impl Card {
        fn new() -> Self {
            let mut regs = [0u32; 64];
            regs[0] = 0x67DF_1002;
            regs[1] = 0x0010_0007; // status: cap list; command: io+mem+bme
            regs[3] = 0x0080_0010; // header type 0 (multi-function)
            regs[4] = 0xD000_000C; // BAR0
            regs[5] = 0x0000_0008;
            regs[0x30 / 4] = 0xFE00_0001; // ROM, enabled by firmware
            regs[0x34 / 4] = 0x40; // caps at 0x40
            regs[0x3C / 4] = 0x0000_010B;
            // PM cap: id 1, next 0x50
            regs[0x40 / 4] = 0x0000_5001;
            // PCIe cap: id 0x10, next 0; devcap with FLR (bit 28)
            regs[0x50 / 4] = 0x0000_0010;
            regs[0x54 / 4] = 1 << 28;
            Self { regs, parent_ctl: 0, dark_polls: 0, flr_capable: true, resets: 0, writes: Vec::new(), pending_polls: 0 }
        }
        fn reset(&mut self) {
            self.resets += 1;
            for i in [4usize, 5, 0x30 / 4, 0x3C / 4] {
                self.regs[i] = 0;
            }
            self.regs[1] = 0x0010_0000; // command cleared, status bits stay
            self.dark_polls = 3;
        }
    }

    impl ConfigWindow for Card {
        fn read32(&self, b: u8, d: u8, f: u8, off: u16) -> u32 {
            match (b, d, f) {
                FN => {
                    if off == 0 && self.dark_polls > 0 {
                        // interior mutability avoided: the poll count
                        // advances through the sleeps instead
                        return 0xFFFF_FFFF;
                    }
                    if off == 0x58 && self.pending_polls > 0 {
                        return 1 << 21; // transactions pending
                    }
                    if off == 0x54 && !self.flr_capable {
                        return 0;
                    }
                    self.regs[off as usize / 4]
                }
                PARENT => match off {
                    0 => 0x1234_1022,
                    0x0C => 0x0001_0000, // header type 1
                    0x3C => self.parent_ctl,
                    _ => 0,
                },
                _ => u32::MAX,
            }
        }
        fn write32(&mut self, b: u8, d: u8, f: u8, off: u16, v: u32) {
            self.writes.push((b, off, v));
            match (b, d, f) {
                FN => {
                    if off == 0x58 && v & (1 << 15) != 0 {
                        self.reset();
                    } else if off == 0x44 && v & 3 == 0 && self.regs[0x44 / 4] & 3 == 3 {
                        self.regs[0x44 / 4] = v;
                        self.reset();
                    } else if off == 4 {
                        // status (upper half) is read-only/RW1C: a command
                        // write never changes it
                        self.regs[1] = (self.regs[1] & 0xFFFF_0000) | (v & 0xFFFF);
                    } else {
                        self.regs[off as usize / 4] = v;
                    }
                }
                PARENT if off == 0x3C => {
                    let was = self.parent_ctl & (1 << 22) != 0;
                    self.parent_ctl = v;
                    if was && v & (1 << 22) == 0 {
                        self.reset();
                    }
                }
                _ => {}
            }
        }
    }

    fn target() -> Target {
        Target { bus: FN.0, device: FN.1, function: FN.2, parent: Some(PARENT) }
    }

    fn run(card: &mut Card, mode: ResetMode) -> (Result<(), ResetError>, Vec<u32>) {
        let mut sleeps = Vec::new();
        // The card goes dark for `dark_polls` sleeps after a reset.
        let result = {
            let card_ptr: *mut Card = card;
            reset_function(
                // SAFETY: single-threaded test; the closure and the
                // window are never used at the same instant.
                unsafe { &mut *card_ptr },
                target(),
                mode,
                &mut |ms| {
                    sleeps.push(ms);
                    // SAFETY: as above.
                    let c = unsafe { &mut *card_ptr };
                    c.dark_polls = c.dark_polls.saturating_sub(1);
                    c.pending_polls = c.pending_polls.saturating_sub(1);
                },
            )
        };
        (result, sleeps)
    }

    #[test]
    fn flr_resets_waits_and_restores_the_config_space() {
        let mut card = Card::new();
        let (r, sleeps) = run(&mut card, ResetMode::Flr);
        assert_eq!(r, Ok(()));
        assert_eq!(card.resets, 1);
        assert!(sleeps.contains(&FLR_WAIT_MS), "the 100 ms the spec owes: {sleeps:?}");
        assert_eq!(card.regs[4], 0xD000_000C, "BAR0 back");
        assert_eq!(card.regs[5], 0x0000_0008, "BAR1 back");
        assert_eq!(card.regs[0x3C / 4], 0x0000_010B, "the interrupt line back");
        assert_eq!(card.regs[1] & 0xFFFF, 7, "COMMAND restored last");
        assert_eq!(card.regs[0x30 / 4], 0xFE00_0000, "ROM address back, decoder off");
        // COMMAND is the very last write; BARs were written before it.
        let last = card.writes.last().unwrap();
        assert_eq!((last.1, last.2), (4, 7));
    }

    #[test]
    fn bus_mastering_is_off_before_the_reset_begins() {
        let mut card = Card::new();
        let _ = run(&mut card, ResetMode::Flr);
        let first = card.writes.first().unwrap();
        assert_eq!((first.1, first.2 & (1 << 2)), (4, 0), "BME cleared first");
    }

    #[test]
    fn power_cycle_goes_through_d3hot_and_back() {
        let mut card = Card::new();
        let (r, sleeps) = run(&mut card, ResetMode::PowerCycle);
        assert_eq!(r, Ok(()));
        assert_eq!(card.resets, 1);
        assert_eq!(sleeps.iter().filter(|&&ms| ms == PM_WAIT_MS).count() >= 2, true);
        assert_eq!(card.regs[0x44 / 4] & 3, 0, "back in D0");
        assert_eq!(card.regs[1] & 0xFFFF, 7);
    }

    #[test]
    fn a_bus_reset_asserts_then_releases_the_parent_and_waits() {
        let mut card = Card::new();
        let (r, sleeps) = run(&mut card, ResetMode::BusReset);
        assert_eq!(r, Ok(()));
        assert_eq!(card.resets, 1);
        assert_eq!(card.parent_ctl & (1 << 22), 0, "SBR released");
        assert!(sleeps.starts_with(&[SBR_HOLD_MS, SBR_WAIT_MS]), "{sleeps:?}");
        assert_eq!(card.regs[4], 0xD000_000C);
    }

    #[test]
    fn missing_prerequisites_refuse_before_any_write() {
        let mut card = Card::new();
        card.flr_capable = false;
        card.regs[0x54 / 4] = 0;
        let (r, _) = run(&mut card, ResetMode::Flr);
        assert_eq!(r, Err(ResetError::Unsupported));
        assert!(card.writes.is_empty(), "nothing was touched");
        let mut card = Card::new();
        let mut t = target();
        t.parent = None;
        let mut sleeps = |_| {};
        assert_eq!(
            reset_function(&mut card, t, ResetMode::BusReset, &mut sleeps),
            Err(ResetError::Unsupported)
        );
        t.parent = Some(FN); // a non-bridge named as the parent
        assert_eq!(
            reset_function(&mut card, t, ResetMode::BusReset, &mut sleeps),
            Err(ResetError::Unsupported)
        );
        assert!(card.writes.is_empty());
    }

    #[test]
    fn the_parent_is_the_bridge_fronting_the_functions_bus() {
        let mut image = ::pci::EcamImage::new();
        image.add_function(0, 1, 0, 0x1022, 0x1234, 0x060400);
        image.set_bridge(0, 1, 1, 1);
        image.add_function(0, 2, 0, 0x1022, 0x1235, 0x060400);
        image.set_bridge(0, 2, 2, 3);
        image.add_function(2, 0, 0, 0x1002, 0x731F, 0x030000);
        assert_eq!(find_parent(&image, 0..=3, 2), Some((0, 2, 0)));
        assert_eq!(find_parent(&image, 0..=3, 1), Some((0, 1, 0)));
        assert_eq!(find_parent(&image, 0..=3, 0), None, "a root-bus function has none");
    }

    #[test]
    fn outstanding_transactions_drain_before_the_flr() {
        let mut card = Card::new();
        card.pending_polls = 3;
        let (r, sleeps) = run(&mut card, ResetMode::Flr);
        assert_eq!(r, Ok(()));
        assert!(sleeps.iter().filter(|&&ms| ms == POLL_MS).count() >= 3, "{sleeps:?}");
    }

    #[test]
    fn a_card_that_never_returns_is_reported() {
        let mut card = Card::new();
        card.dark_polls = u32::MAX; // the poll closure decrements, never reaches 0
        let mut sleeps = |_ms: u32| {};
        // Dark forever: the sleeps here do not advance it.
        struct Dark(Card);
        impl ConfigWindow for Dark {
            fn read32(&self, b: u8, d: u8, f: u8, off: u16) -> u32 {
                if (b, d, f) == FN && off == 0 { 0xFFFF_FFFF } else { self.0.read32(b, d, f, off) }
            }
            fn write32(&mut self, b: u8, d: u8, f: u8, off: u16, v: u32) { self.0.write32(b, d, f, off, v) }
        }
        let mut dark = Dark(card);
        assert_eq!(
            reset_function(&mut dark, target(), ResetMode::Flr, &mut sleeps),
            Err(ResetError::NoReturn)
        );
        let _ = &mut sleeps;
    }
}
