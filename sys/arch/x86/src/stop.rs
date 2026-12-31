//! The CPU on which the kernel dies stops the others.
//!
//! What they go on running trusts the state that has just been found
//! broken: a file server would write it to the disk, the display and device
//! servers would start the video card again and paint over the last words.
//!
//! The others may have interrupts off for ever (spinning on a lock the dying
//! CPU holds), so they are told by an NMI. It runs on a stack of its own and
//! never returns ([`crate::idt`]).

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// CPUs with their IDT and exception stacks loaded: an NMI anywhere else
/// resets the machine. One bit per CPU.
static REACHABLE: AtomicU64 = AtomicU64::new(0);
/// The dying CPU, plus one.
static DYING: AtomicUsize = AtomicUsize::new(0);
/// Who has stopped.
static STOPPED: AtomicU64 = AtomicU64::new(0);

const _: () = assert!(crate::percpu::MAX_CPUS <= 64);

/// How long to wait for the others, in TSC ticks: some tens of
/// milliseconds. One that sits in firmware, or in an NMI already, never
/// answers; the panic goes on without it.
const PATIENCE: u64 = 100_000_000;

/// This CPU can take an NMI from now on.
pub(crate) fn reachable() {
    REACHABLE.fetch_or(1 << crate::percpu::current_cpu(), Ordering::AcqRel);
}

/// The first CPU to get here owns the machine: it returns when the others
/// have stopped (or do not answer). A second one that dies meanwhile stops
/// here itself. No locks, no heap.
pub fn others() {
    // Without a LAPIC only the boot CPU runs.
    if !crate::apic::lapic_ready() {
        return;
    }
    let me = crate::percpu::current_cpu();
    match claim(&DYING, me) {
        Claim::Won => {}
        // The report of a death died too: carry on to the halt.
        Claim::Mine => return,
        Claim::Lost => park(me),
    }
    let others = REACHABLE.load(Ordering::Acquire) & !(1 << me);
    crate::apic::lapic().send_nmi(others);
    let from = crate::regs::read_tsc();
    while STOPPED.load(Ordering::Acquire) & others != others
        && crate::regs::read_tsc().wrapping_sub(from) < PATIENCE
    {
        core::hint::spin_loop();
    }
}

/// An NMI arrived. Does not return if another CPU is dying: that is what
/// the NMI is for.
pub(crate) fn if_told() {
    let me = crate::percpu::current_cpu();
    if told(DYING.load(Ordering::Acquire), me) {
        park(me)
    }
}

fn told(dying: usize, me: usize) -> bool {
    dying != 0 && dying != me + 1
}

#[derive(Debug, PartialEq, Eq)]
enum Claim {
    Won,
    Mine,
    Lost,
}

fn claim(dying: &AtomicUsize, me: usize) -> Claim {
    match dying.compare_exchange(0, me + 1, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Claim::Won,
        Err(owner) if owner == me + 1 => Claim::Mine,
        Err(_) => Claim::Lost,
    }
}

/// Not [`crate::regs::halt`]: `debug.py run --catch-panic` breaks there and
/// must see the CPU that died.
#[inline(never)]
fn park(me: usize) -> ! {
    STOPPED.fetch_or(1 << me, Ordering::AcqRel);
    loop {
        x86_64::instructions::interrupts::disable();
        x86_64::instructions::hlt();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_cpu_to_die_owns_the_machine() {
        let dying = AtomicUsize::new(0);
        assert_eq!(claim(&dying, 0), Claim::Won, "CPU 0 is a CPU, not «nobody»");
        assert_eq!(claim(&dying, 0), Claim::Mine);
        assert_eq!(claim(&dying, 3), Claim::Lost);
        assert_eq!(dying.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn an_nmi_stops_only_the_others_and_only_after_a_death() {
        assert!(!told(0, 0), "a watchdog's NMI is reported, not swallowed");
        assert!(!told(3, 2), "the dying CPU itself");
        assert!(told(3, 0) && told(3, 3) && told(1, 5));
    }
}
