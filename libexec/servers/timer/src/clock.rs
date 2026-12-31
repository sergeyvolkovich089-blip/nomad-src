//! The clock-source backends — the portability core (docs/servers.md
//! §9, the *portability first* rule): the server's whole logic runs
//! against the [`Clock`] seam, and the machine's `timer.backend`
//! variable picks the implementation. One ABI, two worlds:
//!
//! * **`HpetClock`** (x86) — the HPET block behind the [`HpetRegs`]
//!   register-file seam: the general capabilities' femtosecond period
//!   scales the counter to nanoseconds, the comparator arms one-shot
//!   alarms, the legacy-replacement mode routes the line to the MADT
//!   override's GSI (the loader's `timer.gsi` fact — firmware truth,
//!   not a magic number).
//! * **`GtClock`** (ARM, the port's next backend) — the Generic
//!   Timer's counter reads at EL0 (`CNTPCT_EL0`), the alarm needs an
//!   EL1 assist; the seam is already the shape, the backend lands
//!   without the server's logic changing.
//!
//! A backend the crate does not know is a bring-up refusal — never a
//! guess (the chooser's fail-closed rule).

// ---------------------------------------------------------------------------
// The register-file seam (the serial `UartIo` pattern: the adapter owns
// the MMIO, the model owns the math)
// ---------------------------------------------------------------------------

/// The HPET register file at the mapped window: 32- and 64-bit
/// registers at their spec offsets.
pub trait HpetRegs {
    fn r32(&mut self, offset: u64) -> u32;
    fn w32(&mut self, offset: u64, value: u32);
    fn r64(&mut self, offset: u64) -> u64;
    fn w64(&mut self, offset: u64, value: u64);
}

/// The spec offsets (IA-PC HPET 1.0a): GCAP 0x000 (64), GEN_CONF
/// 0x010, GIS 0x020, main counter 0x0F0 (64); timer blocks from
/// 0x100, stride 0x20 — config +0x00 (32), comparator +0x08 (64).
pub mod reg {
    pub const GCAP: u64 = 0x000;
    pub const GEN_CONF: u64 = 0x010;
    pub const GIS: u64 = 0x020;
    pub const COUNTER: u64 = 0x0F0;
    pub const fn timer_cfg(n: u64) -> u64 {
        0x100 + n * 0x20
    }
    pub const fn timer_cmp(n: u64) -> u64 {
        0x108 + n * 0x20
    }
    // GCAP fields.
    pub const GCAP_COMPARATORS_SHIFT: u64 = 8;
    pub const GCAP_COMPARATORS_MASK: u64 = 0x1F;
    pub const GCAP_64BIT: u64 = 1 << 13;
    pub const GCAP_LEGACY_CAPABLE: u64 = 1 << 15;
    pub const GCAP_PERIOD_SHIFT: u64 = 32;
    // GEN_CONF bits.
    pub const CONF_ENABLE: u32 = 1;
    pub const CONF_LEGACY: u32 = 1 << 1;
    // Timer config bits (IA-PC HPET 1.0a, Timer N Configuration and
    // Capability): bit 1 T1_INT_TYPE (0 edge / 1 level), bit 2
    // T1_INT_ENB, bit 3 T1_TYPE (0 one-shot / 1 periodic), bits 4-6
    // read-only caps (PER_CAP / 64CAP / SIZE). The old constants put
    // the level bit in a read-only cap and the enable in T1_SIZE — the
    // comparator was never enabled and every external line sat silent
    // (the 2026-11-13 HPET hunt).
    pub const T_ROUTING_MASK: u32 = 0x1F; // the 5-bit routing capacity
    pub const T_ROUTING_SHIFT: u32 = 9; // the field sits at bits 9..13
    pub const T_LEVEL_TRIGGERED: u32 = 1 << 1;
    pub const T_INT_ENABLE: u32 = 1 << 2;
    pub const T_ONE_SHOT: u32 = 0;
}

// ---------------------------------------------------------------------------
// The Clock seam (the portability boundary)
// ---------------------------------------------------------------------------

/// Why a backend bring-up or an arm refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockError {
    /// The block is not a representable clock (no comparators, a
    /// counter period of zero or absurd).
    BadBlock,
    /// The deadline is out of the counter's representable range.
    Deadline,
    /// The register seam refused (the kernel side of a map is gone).
    Hardware,
}

/// One clock source: the monotonic nanoseconds and one one-shot
/// alarm. The server's logic knows no more.
pub trait Clock {
    /// The monotonic nanoseconds since boot.
    fn now_ns(&mut self) -> u64;
    /// Arms the one-shot alarm for `deadline_ns` (absolute). An alarm
    /// in the past fires immediately by the hardware's own rule — the
    /// server never arms one; this is the driver's contract only.
    fn arm(&mut self, deadline_ns: u64) -> Result<(), ClockError>;
    /// Disarms (the deadline list emptied or moved far).
    fn disarm(&mut self) -> Result<(), ClockError>;
    /// The line's GSI the alarm delivers on (the bring-up's answer —
    /// the server `SYS_IRQ_CREATE`s through its delegated authority).
    fn gsi(&self) -> u64;
}

/// The x86 backend: the HPET block behind any [`HpetRegs`]. Generic
/// over the seam — the entry code instantiates it over the mapped
/// MMIO window, the tests over scripted registers.
pub struct HpetClock<R: HpetRegs> {
    regs: R,
    /// The counter's period in femtoseconds (GCAP's words).
    period_fs: u64,
    /// The GSI the timer line delivers on (the `timer.gsi` fact).
    gsi: u64,
}

impl<R: HpetRegs> HpetClock<R> {
    /// Brings the block up: validates the capabilities (≥ 1
    /// comparator, a sane period, 64-bit counter, the legacy
    /// replacement the override plan relies on), stops the legacy
    /// PIT routing by taking it over (`CONF_LEGACY` — QEMU and real
    /// hardware alike route the i8259 lines off), enables the block
    /// and configures timer 0: edge-triggered, one-shot, routing to
    /// `gsi`, interrupts disabled until the first arm.
    pub fn bring_up(mut regs: R, gsi: u64) -> Result<Self, ClockError> {
        let gcap = regs.r64(reg::GCAP);
        let comparators = (gcap >> reg::GCAP_COMPARATORS_SHIFT) & reg::GCAP_COMPARATORS_MASK;
        if comparators == 0 || gcap & reg::GCAP_64BIT == 0 || gcap & reg::GCAP_LEGACY_CAPABLE == 0
        {
            return Err(ClockError::BadBlock);
        }
        let period_fs = gcap >> reg::GCAP_PERIOD_SHIFT;
        // The spec's floor is 10 MHz (≤ 100_000_000 fs); a period of
        // zero or absurd scales the counter into nonsense — refuse.
        if period_fs == 0 || period_fs > 100_000_000 {
            return Err(ClockError::BadBlock);
        }
        if gsi > reg::T_ROUTING_MASK as u64 {
            return Err(ClockError::Deadline);
        }
        // Stop, take the legacy lines, reset the status word.
        regs.w32(reg::GEN_CONF, 0);
        regs.w32(reg::GIS, u32::MAX);
        // Timer 0: the routing value rides the routing FIELD (bits
        // 9..13 — ignored under `CONF_LEGACY`, which hard-routes timer
        // 0 to GSI 2, but honest when legacy is off). Use an edge-triggered
        // one-shot to match the IO-APIC entry.
        regs.w32(
            reg::timer_cfg(0),
            (gsi as u32 & reg::T_ROUTING_MASK) << reg::T_ROUTING_SHIFT,
        );
        regs.w32(reg::GEN_CONF, reg::CONF_ENABLE | reg::CONF_LEGACY);
        Ok(Self { regs, period_fs, gsi })
    }

    /// The counter's ticks for `ns` (the multiply rides u128 — the
    /// period is femtoseconds and the deadlines are whole seconds
    /// away; a u64 multiply overflows long before that matters).
    fn ticks_for(&self, ns: u64) -> u128 {
        (ns as u128 * 1_000_000) / self.period_fs as u128
    }

    /// The nanoseconds for `ticks` (the inverse scaling, truncating —
    /// a clock only ever reads forward).
    fn ns_of(&self, ticks: u128) -> u64 {
        (ticks * self.period_fs as u128 / 1_000_000) as u64
    }
}

impl<R: HpetRegs> Clock for HpetClock<R> {
    fn now_ns(&mut self) -> u64 {
        let ticks = self.regs.r64(reg::COUNTER);
        self.ns_of(ticks as u128)
    }

    fn arm(&mut self, deadline_ns: u64) -> Result<(), ClockError> {
        // Validate BEFORE touching the line: a refused deadline must
        // leave the live alarm exactly as it was. The pre-fix order
        // (disable, then validate) was the 2026-11-14 audit's
        // machine-wide wedge — a `SLEEP` the clock cannot represent
        // (deadline 0, or under one tick) disabled the previous head's
        // interrupt and nothing re-armed it: every pending sleep on
        // the machine hung forever, `expire` being reachable only from
        // the alarm's own notification.
        let target = self.ticks_for(deadline_ns);
        if target == 0 || target > u64::MAX as u128 {
            return Err(ClockError::Deadline);
        }
        // Disable the interrupt line first: a comparator written while
        // enabled can fire on the old match.
        let cfg = self.regs.r32(reg::timer_cfg(0));
        self.regs
            .w32(reg::timer_cfg(0), cfg & !reg::T_INT_ENABLE);
        self.regs.w64(reg::timer_cmp(0), target as u64);
        // Clear the stale status (a disabled comparator's bit) and
        // enable: the next match pulses the line.
        self.regs.w32(reg::GIS, 1);
        self.regs
            .w32(reg::timer_cfg(0), cfg | reg::T_INT_ENABLE);
        // A close deadline can pass while IRQ generation is disabled.
        // Keep the deadline in software and schedule another edge with
        // enough lead time to complete the comparator write.
        const RETRY_LEAD_TICKS: u64 = 128;
        let mut now = self.regs.r64(reg::COUNTER);
        if now >= target as u64 {
            loop {
                self.regs
                    .w64(reg::timer_cmp(0), now.wrapping_add(RETRY_LEAD_TICKS));
                let after = self.regs.r64(reg::COUNTER);
                if after.wrapping_sub(now) < RETRY_LEAD_TICKS {
                    break;
                }
                now = after;
            }
        }
        // TEMP DIAG (hpet hunt — remove with it): the readback proves
        // the MMIO writes landed (cfg's INT_ENABLE, the comparator
        // value, GEN_CONF's enable+legacy). Hex-encoded, the log ring
        // (the honest nomad v1 — PORT.md's missing `SYS_LOG`).
        {
            let rcfg = self.regs.r32(reg::timer_cfg(0));
            let rcmp = self.regs.r64(reg::timer_cmp(0));
            let rgen = self.regs.r32(reg::GEN_CONF);
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut buf = *b"arm: cfg=xxxxxxxx cmp=xxxxxxxx gen=x";
            let mut put = |at: usize, v: u64, width: usize| {
                for i in 0..width {
                    buf[at + i] = HEX[((v >> (4 * (width - 1 - i))) & 0xF) as usize];
                }
            };
            put(9, rcfg as u64, 8);
            put(22, rcmp, 8);
            put(35, rgen as u64, 1);
            nomad::log::log(&buf);
        }
        Ok(())
    }

    fn disarm(&mut self) -> Result<(), ClockError> {
        let cfg = self.regs.r32(reg::timer_cfg(0));
        self.regs
            .w32(reg::timer_cfg(0), cfg & !reg::T_INT_ENABLE);
        self.regs.w32(reg::GIS, 1);
        // TEMP DIAG (hpet hunt — remove with it): the second arm died
        // silently — this line names the silencer (a cancel's empty
        // list) versus a fire the line never raised.
        {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut buf = *b"disarm: cfg=xxxxxxxx";
            for i in 0..8 {
                buf[11 + i] = HEX[((cfg as u64 >> (4 * (7 - i))) & 0xF) as usize];
            }
            nomad::log::log(&buf);
        }
        Ok(())
    }

    fn gsi(&self) -> u64 {
        self.gsi
    }
}

// ---------------------------------------------------------------------------
// The scripted registers (the host tests' machine)
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) struct FakeRegs {
    pub mem: alloc::vec::Vec<(u64, u64)>,
    pub writes: alloc::vec::Vec<(u64, u64, u64)>,
}

#[cfg(test)]
impl FakeRegs {
    pub fn hpet() -> Self {
        // A plausible q35 block: 10 MHz tick (100_000_000 fs), 3
        // comparators, 64-bit, legacy-capable, vendor 0x8086 rev 1.
        // The spec floor's tick: 100_000_000 fs = 100 ns. Vendor
        // 0x8086, revision 1, legacy-capable, 64-bit, 3 comparators
        // (encoded 2).
        let gcap: u64 = (100_000_000u64 << 32)
            | (0x8086u64 << 16)
            | (1u64 << 15) // legacy replacement capable
            | (1u64 << 13) // a 64-bit counter
            | (2u64 << 8) // 3 comparators (encoded 2)
            | 1; // revision 1
        let mut mem: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
        mem.push((reg::GCAP, gcap));
        mem.push((reg::COUNTER, 0));
        Self { mem, writes: alloc::vec::Vec::new() }
    }

    fn get(&mut self, offset: u64) -> &mut u64 {
        if let Some(at) = self.mem.iter().position(|(o, _)| *o == offset) {
            return &mut self.mem[at].1;
        }
        self.mem.push((offset, 0));
        let last = self.mem.last_mut().unwrap();
        &mut last.1
    }
}

#[cfg(test)]
impl HpetRegs for FakeRegs {
    fn r32(&mut self, offset: u64) -> u32 {
        self.r64(offset) as u32
    }

    fn w32(&mut self, offset: u64, value: u32) {
        self.w64(offset, value as u64);
    }

    fn r64(&mut self, offset: u64) -> u64 {
        *self.get(offset)
    }

    fn w64(&mut self, offset: u64, value: u64) {
        let before = *self.get(offset);
        self.writes.push((offset, value, before));
        *self.get(offset) = value;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_block_brings_up_and_scales_the_counter() {
        let regs = FakeRegs::hpet();
        let mut clock = HpetClock::bring_up(regs, 2).expect("the block brings up");
        assert_eq!(clock.gsi(), 2);
        assert_eq!(
            clock.regs.r32(reg::timer_cfg(0)) & reg::T_LEVEL_TRIGGERED,
            0,
        );
        // The bring-up dialogue: stop → status clear → timer config →
        // enable (the legacy bit on).
        let writes = clock.regs.writes.clone();
        assert!(writes
            .iter()
            .any(|&(o, v, _)| o == reg::GEN_CONF && v == reg::CONF_ENABLE as u64 | reg::CONF_LEGACY as u64));
        // 100_000_000 fs = 100 ns per tick: 1_000_000 ns = 10_000 ticks.
        *clock.regs.get(reg::COUNTER) = 10_000;
        assert_eq!(clock.now_ns(), 1_000_000);
        *clock.regs.get(reg::COUNTER) = 20_000;
        assert_eq!(clock.now_ns(), 2_000_000);
    }

    #[test]
    fn a_bad_block_refuses_the_bring_up() {
        // No comparators.
        let mut regs = FakeRegs::hpet();
        *regs.get(reg::GCAP) &= !(0x1F << 8);
        assert!(matches!(
            HpetClock::bring_up(regs, 2),
            Err(ClockError::BadBlock)
        ));
        // 32-bit counter.
        let mut regs = FakeRegs::hpet();
        *regs.get(reg::GCAP) &= !reg::GCAP_64BIT;
        assert!(matches!(
            HpetClock::bring_up(regs, 2),
            Err(ClockError::BadBlock)
        ));
        // No legacy replacement.
        let mut regs = FakeRegs::hpet();
        *regs.get(reg::GCAP) &= !reg::GCAP_LEGACY_CAPABLE;
        assert!(matches!(
            HpetClock::bring_up(regs, 2),
            Err(ClockError::BadBlock)
        ));
        // A period beyond the spec's floor (1 GHz tick).
        let mut regs = FakeRegs::hpet();
        *regs.get(reg::GCAP) |= 1_000_000_000u64 << 32;
        assert!(matches!(HpetClock::bring_up(regs, 2), Err(ClockError::BadBlock)));
        // A GSI beyond the routing field.
        assert!(matches!(
            HpetClock::bring_up(FakeRegs::hpet(), 32),
            Err(ClockError::Deadline)
        ));
    }

    #[test]
    fn arming_disables_writes_and_reenables_in_order() {
        let regs = FakeRegs::hpet();
        let mut clock = HpetClock::bring_up(regs, 2).unwrap();
        clock.regs.writes.clear();
        // 2_000_000 ns = 20_000 ticks.
        clock.arm(2_000_000).expect("the arm holds");
        let seq: alloc::vec::Vec<(u64, u64)> =
            clock.regs.writes.iter().map(|&(o, v, _)| (o, v)).collect();
        // A future deadline is programmed before enabling interrupts.
        let cfg = reg::timer_cfg(0);
        let dis = seq.iter().position(|&(o, _)| o == cfg).unwrap();
        let cmp = seq.iter().position(|&(o, _)| o == reg::timer_cmp(0)).unwrap();
        let en = seq.iter().rposition(|&(o, _)| o == cfg).unwrap();
        assert!(dis < cmp && cmp < en);
        let v = clock.regs.get(reg::timer_cmp(0));
        assert_eq!(*v, 20_000, "2 ms at 100 ns/tick");
        let v = clock.regs.get(cfg);
        assert_eq!(*v & reg::T_INT_ENABLE as u64, reg::T_INT_ENABLE as u64);
    }

    #[test]
    fn a_passed_deadline_schedules_an_edge_in_the_future() {
        let mut clock = HpetClock::bring_up(FakeRegs::hpet(), 2).unwrap();
        *clock.regs.get(reg::COUNTER) = 20_000;

        clock.arm(2_000_000).unwrap();

        assert!(*clock.regs.get(reg::timer_cmp(0)) > 20_000);
        assert_ne!(clock.regs.r32(reg::timer_cfg(0)) & reg::T_INT_ENABLE, 0);
    }

    #[test]
    fn an_absurd_deadline_refuses_without_touching_the_comparator() {
        let regs = FakeRegs::hpet();
        let mut clock = HpetClock::bring_up(regs, 2).unwrap();
        clock.regs.writes.clear();
        assert_eq!(clock.arm(0), Err(ClockError::Deadline));
        assert!(!clock.regs.writes.iter().any(|&(o, ..)| o == reg::timer_cmp(0)));
        // The strengthened half: the refusal touches NOTHING — not the
        // comparator, not the config word that silences the line. The
        // pre-fix order wrote the disable before validating.
        assert!(
            clock.regs.writes.is_empty(),
            "a refused arm must not touch the line"
        );
    }

    #[test]
    fn a_refused_arm_leaves_the_live_alarm_untouched() {
        // The machine-wide wedge shape: a live alarm (the previous
        // head's), then a SLEEP the clock cannot represent. The refusal
        // must not silence the machine's only alarm — pre-fix, every
        // pending sleep hung forever (`expire` runs only from the
        // alarm's own notification).
        let regs = FakeRegs::hpet();
        let mut clock = HpetClock::bring_up(regs, 2).unwrap();
        clock.arm(2_000_000).expect("the first arm holds");
        clock.regs.writes.clear();
        assert_eq!(clock.arm(0), Err(ClockError::Deadline));
        assert!(
            clock.regs.writes.is_empty(),
            "the refusal touched nothing"
        );
        let v = clock.regs.get(reg::timer_cfg(0));
        assert_eq!(
            *v & reg::T_INT_ENABLE as u64,
            reg::T_INT_ENABLE as u64,
            "the live alarm's line stays enabled"
        );
        assert_eq!(*clock.regs.get(reg::timer_cmp(0)), 20_000);
    }

    #[test]
    fn disarm_silences_the_line() {
        let regs = FakeRegs::hpet();
        let mut clock = HpetClock::bring_up(regs, 2).unwrap();
        clock.arm(2_000_000).unwrap();
        clock.disarm().unwrap();
        let v = clock.regs.get(reg::timer_cfg(0));
        assert_eq!(*v & reg::T_INT_ENABLE as u64, 0);
        let v = clock.regs.get(reg::GIS);
        assert_eq!(*v, 1, "the stale status bit cleared");
    }
}
