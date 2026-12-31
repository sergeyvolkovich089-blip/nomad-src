//! What the IOMMU has refused: a unit keeps a log of it and raises an
//! interrupt. Without this a fault is silent, the device just does not
//! answer.
//!
//! A device can fail as fast as it can do DMA, and its driver may want it
//! to. So the CPU's part of it is bounded:
//!
//! * the first event of a unit interrupts, and with that its interrupt is
//!   off until the timer's next look, about 0.1 s later;
//! * a look reads what the log holds at its start, at most the whole log;
//! * a line of text takes a serial port 9 ms, so the lines come out of an
//!   [`Allowance`]; what does not fit is counted.
//!
//! The timer looks into the logs whether an interrupt came or not: on a
//! board whose unit cannot raise one, or loses it, a fault is seen later.

use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The vector the units interrupt with.
pub const FAULT_VECTOR: u8 = 0x41;

/// The fault logs of all units of an IOMMU driver.
///
/// Both functions run in interrupts: nothing in them waits for a lock that
/// the interrupted code may hold, and nothing allocates.
pub(crate) trait FaultLog: Sync {
    /// No unit interrupts any more.
    fn silence(&self);

    /// Reads the logs. `listen` — the next fault may interrupt again; one
    /// that comes meanwhile is read here or interrupts, but is not lost.
    fn read_faults(&self, report: &mut Report<'_>, listen: bool);
}

static WATCHED: spin::Once<&'static dyn FaultLog> = spin::Once::new();
/// TSC of the timer's last look.
static LAST_LOOK: AtomicU64 = AtomicU64::new(0);

/// From now on the timer and the units' interrupt read this log.
pub(crate) fn watch(iommu: &'static dyn FaultLog) {
    WATCHED.call_once(|| iommu);
}

/// The timer's look, once in about 0.1 s (2^28 cycles) for all CPUs.
pub(crate) fn poll() {
    let Some(&iommu) = WATCHED.get() else { return };
    // SAFETY: the counter is there on every x86-64.
    let now = unsafe { core::arch::x86_64::_rdtsc() };
    let last = LAST_LOOK.load(Ordering::Relaxed);
    if now.wrapping_sub(last) >= 1 << 28
        && LAST_LOOK.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        LINES.refill();
        look(iommu, true);
    }
}

/// A unit has interrupted. The caller sends the EOI.
pub(crate) fn interrupt() {
    if let Some(&iommu) = WATCHED.get() {
        iommu.silence();
        look(iommu, false);
    }
}

fn look(iommu: &dyn FaultLog, listen: bool) {
    let mut report = Report::new(&LINES);
    iommu.read_faults(&mut report, listen);
    // The units' lock is free again: nobody waits for the port with us.
    crate::debug::log_from_interrupt(report.text());
}

static LINES: Allowance = Allowance::new();

/// How many lines the faults may still take in the log: a few at once,
/// then about one in a second.
pub(crate) struct Allowance {
    left: AtomicU32,
    looks: AtomicU32,
    /// Lines that did not get in since the last one that did.
    unsaid: AtomicU32,
}

impl Allowance {
    const AT_ONCE: u32 = 8;
    const LOOKS_A_LINE: u32 = 8;

    pub const fn new() -> Self {
        Self { left: AtomicU32::new(Self::AT_ONCE), looks: AtomicU32::new(0), unsaid: AtomicU32::new(0) }
    }

    /// The timer has come by.
    pub fn refill(&self) {
        if self.looks.fetch_add(1, Ordering::Relaxed) % Self::LOOKS_A_LINE == 0 {
            let more = |n: u32| (n < Self::AT_ONCE).then_some(n + 1);
            let _ = self.left.try_update(Ordering::Relaxed, Ordering::Relaxed, more);
        }
    }

    fn take(&self) -> bool {
        self.left.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_ok()
    }
}

/// A full allowance of long lines.
const REPORT_BYTES: usize = 1536;

/// The text of one look, put together under the units' lock and written
/// after it.
pub(crate) struct Report<'a> {
    lines: &'a Allowance,
    text: [u8; REPORT_BYTES],
    len: usize,
}

impl<'a> Report<'a> {
    pub fn new(lines: &'a Allowance) -> Self {
        Self { lines, text: [0; REPORT_BYTES], len: 0 }
    }

    /// One line, whole or not at all.
    pub fn line(&mut self, what: fmt::Arguments<'_>) {
        let start = self.len;
        let unsaid = self.lines.unsaid.load(Ordering::Relaxed);
        let fits = self.lines.take()
            && (unsaid == 0 || writeln!(self, "iommu: {unsaid} more lines like these left out").is_ok())
            && writeln!(self, "{what}").is_ok();
        if fits {
            self.lines.unsaid.fetch_sub(unsaid, Ordering::Relaxed);
        } else {
            self.len = start;
            self.lines.unsaid.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.text[..self.len]).unwrap_or("iommu: faults\n")
    }
}

impl fmt::Write for Report<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.text.get_mut(self.len..end).ok_or(fmt::Error)?.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

// ---------- The message of a unit that is a PCI function ----------

/// The first 256 bytes of a function's configuration space, segment 0.
pub trait PciConfig {
    fn read(&self, id: u16, offset: u8) -> u32;
    fn write(&self, id: u16, offset: u8, value: u32);
}

/// Has a PCI function send its MSI as [`FAULT_VECTOR`] to a CPU. `false` —
/// it has no MSI.
pub(crate) fn set_message(config: &dyn PciConfig, id: u16, apic: u8) -> bool {
    const COMMAND: u8 = 0x04;
    const HAS_LIST: u32 = 1 << 20;
    const BUS_MASTER: u32 = 1 << 2;
    const MSI: u32 = 0x05;
    const ENABLE: u32 = 1 << 16;
    const SEVERAL: u32 = 0b111 << 20;
    const WIDE: u32 = 1 << 23;
    const MASKS: u32 = 1 << 24;

    let command = config.read(id, COMMAND);
    if command == u32::MAX || command & HAS_LIST == 0 {
        return false;
    }
    let mut at = config.read(id, 0x34) as u8 & 0xFC;
    // As many capabilities as fit: a list that is a ring ends here too.
    for _ in 0..48 {
        if at < 0x40 {
            return false;
        }
        let head = config.read(id, at);
        if head & 0xFF != MSI {
            at = (head >> 8) as u8 & 0xFC;
            continue;
        }
        config.write(id, at, head & !(ENABLE | SEVERAL));
        config.write(id, at + 4, 0xFEE0_0000 | u32::from(apic) << 12);
        let mut data = at + 8;
        if head & WIDE != 0 {
            config.write(id, data, 0);
            data += 4;
        }
        config.write(id, data, u32::from(FAULT_VECTOR));
        if head & MASKS != 0 {
            config.write(id, data + 4, 0);
        }
        // The status half is cleared by ones: zeros leave it alone.
        config.write(id, COMMAND, command & 0xFFFF | BUS_MASTER);
        config.write(id, at, head & !SEVERAL | ENABLE);
        return true;
    }
    false
}

/// One look of a driver's logs, for its tests: the text.
#[cfg(test)]
pub(crate) fn read(iommu: &dyn FaultLog, listen: bool) -> std::string::String {
    let lines = Allowance::new();
    let mut report = Report::new(&lines);
    iommu.read_faults(&mut report, listen);
    report.text().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_of_faults_takes_few_lines() {
        let lines = Allowance::new();
        let mut said = 0;
        for tick in 0..80 {
            lines.refill();
            let mut report = Report::new(&lines);
            for address in 0..256 {
                report.line(format_args!("unit: DMA refused at {:#x}", tick * address));
            }
            said += report.text().lines().count();
        }
        // The burst, a line in every eighth look, and before each of those
        // how many were left out.
        assert!((16..=30).contains(&said), "{said} lines in 8 seconds");
        // After a quiet time there is room again.
        (0..80).for_each(|_| lines.refill());
        let mut report = Report::new(&lines);
        (0..9).for_each(|i| report.line(format_args!("fault {i}")));
        assert!(report.text().starts_with("iommu: "), "{}", report.text());
        assert!(report.text().ends_with("fault 7\n"));
    }

    #[test]
    fn a_long_line_does_not_break_the_report() {
        let lines = Allowance::new();
        let mut report = Report::new(&lines);
        for _ in 0..8 {
            report.line(format_args!("{:300}", "x"));
        }
        assert!(report.text().lines().all(|l| l.len() == 300));
        assert_eq!(report.text().lines().count(), 5);
        assert_eq!(lines.unsaid.load(Ordering::Relaxed), 3);
    }
}
