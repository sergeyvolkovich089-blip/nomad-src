//! Process-context identifiers (2026-12-09): an address-space switch
//! keeps the TLB entries of the address spaces this CPU ran recently.
//!
//! Without PCID every CR3 load drops every non-global entry. With
//! CR4.PCIDE each entry is tagged with the 12-bit PCID of the CR3 it was
//! filled under; a load with bit 63 set keeps them all, and an entry is
//! only ever used while its PCID is the current one.
//!
//! # Assignment (Linux-style, per CPU)
//!
//! Each CPU keeps [`NSLOTS`] slots; slot `i` owns PCID `i + 1`. PCID 0
//! belongs to the kernel root (boot, and the CPU leaving a dying address
//! space). A slot names the address space by its [`AsTlb`] id — unique
//! for the life of the kernel, never a reused root — and the address
//! space's flush generation its entries are known to reflect.
//!
//! Loading an address space: a slot with its id whose generation is
//! current (and not marked stale) loads with bit 63, no flush; else the
//! slot (or a round-robin victim) is reloaded with a flush of that PCID.
//!
//! # Why lazy CPUs need no IPI
//!
//! Every user-range shootdown advances the address space's generation
//! ([`AsTlb`], under the publisher's lock) *before* the publisher reads
//! which CPUs run that root ([`crate::tlb`]). A loader records its root
//! (`note_root`), fences, then reads the generation. Either the
//! publisher sees the root and targets the CPU (its handler invalidates
//! the range in the current PCID), or the loader reads the new
//! generation and flushes the PCID as it loads it. A CPU that ran the
//! address space earlier and runs something else now still holds its
//! old entries, but under a PCID that is not current: the hardware does
//! not use them, and the next load of that address space sees its slot
//! behind and flushes. A recycled slot is always loaded with a flush.
//! So a freed frame stays unreachable through every CPU's TLB, and the
//! shootdown barrier waits only for the CPUs running the address space.
//!
//! Kernel ranges (the direct map) are invalidated with `invlpg` in the
//! current PCID — global entries in every PCID — and every other slot is
//! marked stale, in case the bootloader's upper half is not global.
//!
//! The load runs with interrupts off and takes no lock: no shootdown
//! handler runs between choosing the flush and writing CR3.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::percpu::MAX_CPUS;

/// Dynamic PCIDs per CPU (1..=NSLOTS). A desktop switches among a
/// compositor, its clients, audio and servers: sixteen keeps them warm.
pub const NSLOTS: usize = 16;
/// `cur` value for the kernel root (PCID 0).
const KERNEL: usize = NSLOTS;
/// CR3 bit 63: keep the TLB entries of the loaded PCID.
const NOFLUSH: u64 = 1 << 63;
const ADDR: u64 = 0x000F_FFFF_FFFF_F000;

static ENABLED: AtomicBool = AtomicBool::new(false);
static INVPCID: AtomicBool = AtomicBool::new(false);
/// Address-space ids: 0 marks an empty slot.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The TLB identity of one address space: an id never reused, and the
/// generation of its last user-range shootdown.
#[derive(Debug)]
pub struct AsTlb {
    id: u64,
    generation: AtomicU64,
}

impl AsTlb {
    pub fn new() -> Self {
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            generation: AtomicU64::new(0),
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// The next generation: called by the shootdown publisher under its
    /// lock, after the page tables changed, before it reads the roots.
    pub(crate) fn advance(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }
}

impl Default for AsTlb {
    fn default() -> Self {
        Self::new()
    }
}

/// One CPU's slots. Only that CPU touches them (interrupts off, or its
/// own shootdown handler), so the atomics are relaxed.
struct Slots {
    id: [AtomicU64; NSLOTS],
    generation: [AtomicU64; NSLOTS],
    /// The loaded slot, or [`KERNEL`].
    cur: AtomicUsize,
    /// Round-robin victim.
    next: AtomicUsize,
    /// Bit `i`: slot `i` flushes on its next load; bit [`KERNEL`]: PCID 0.
    stale: AtomicU64,
}

#[allow(clippy::declare_interior_mutable_const)]
const SLOTS0: Slots = {
    const Z: AtomicU64 = AtomicU64::new(0);
    Slots {
        id: [Z; NSLOTS],
        generation: [Z; NSLOTS],
        cur: AtomicUsize::new(KERNEL),
        next: AtomicUsize::new(0),
        stale: AtomicU64::new(0),
    }
};

static CPUS: [Slots; MAX_CPUS] = [SLOTS0; MAX_CPUS];

const ALL: u64 = (1 << (NSLOTS + 1)) - 1;

/// Whether CR4.PCIDE is on (on every CPU, or on none).
#[inline]
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Whether INVPCID is used.
pub fn invpcid() -> bool {
    INVPCID.load(Ordering::Relaxed)
}

fn slots() -> &'static Slots {
    &CPUS[crate::tlb::my_cpu().min(MAX_CPUS - 1)]
}

/// Turns PCID on for this CPU. The BSP decides from CPUID (`allow`
/// false keeps today's behaviour); every AP follows it and must have
/// the same features. Returns whether PCID is on.
///
/// # Safety
/// Ring 0, interrupts off, after the per-CPU block is loaded, before
/// this CPU loads any user address space.
#[cfg(not(test))]
pub unsafe fn init_cpu(bsp: bool, allow: bool) -> bool {
    use x86_64::registers::control::{Cr4, Cr4Flags};
    let cpu = raw_cpuid::CpuId::new();
    let has_pcid = cpu.get_feature_info().is_some_and(|f| f.has_pcid());
    let has_invpcid = cpu.get_extended_feature_info().is_some_and(|f| f.has_invpcid());
    if bsp {
        ENABLED.store(allow && has_pcid, Ordering::Relaxed);
        INVPCID.store(allow && has_pcid && has_invpcid, Ordering::Relaxed);
    }
    if !enabled() {
        return false;
    }
    assert!(has_pcid && (has_invpcid || !invpcid()), "pcid: an AP lacks the BSP's PCID/INVPCID");
    // CR3[11:0] must be zero when PCIDE goes on (#GP otherwise): drop
    // PWT/PCD the loader may have set, keeping the root (a flush, once).
    let raw = read_raw();
    if raw & 0xFFF != 0 {
        // SAFETY: the same root, low bits cleared.
        unsafe { write_raw(raw & ADDR) };
    }
    // SAFETY: PCID is supported (CPUID) and CR3[11:0] is zero.
    unsafe { Cr4::write(Cr4::read() | Cr4Flags::PCID) };
    let s = slots();
    for i in 0..NSLOTS {
        s.id[i].store(0, Ordering::Relaxed);
    }
    s.cur.store(KERNEL, Ordering::Relaxed);
    // PCID 0 holds whatever root the loader ran: the first kernel-root
    // load flushes it.
    s.stale.store(1 << KERNEL, Ordering::Relaxed);
    true
}

/// Host tests: turn the PCID path on or off.
#[cfg(test)]
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
    let s = slots();
    for i in 0..NSLOTS {
        s.id[i].store(0, Ordering::Relaxed);
        s.generation[i].store(0, Ordering::Relaxed);
    }
    s.cur.store(KERNEL, Ordering::Relaxed);
    s.next.store(0, Ordering::Relaxed);
    s.stale.store(1 << KERNEL, Ordering::Relaxed);
}

/// Host tests: this CPU's slot for address space `id` — (slot,
/// generation, stale) — and the loaded slot.
#[cfg(test)]
pub(crate) fn slot_state(id: u64) -> (Option<(usize, u64, bool)>, usize) {
    let s = slots();
    let stale = s.stale.load(Ordering::Relaxed);
    let hit = (0..NSLOTS)
        .find(|&i| s.id[i].load(Ordering::Relaxed) == id)
        .map(|i| (i, s.generation[i].load(Ordering::Relaxed), stale & (1 << i) != 0));
    (hit, s.cur.load(Ordering::Relaxed))
}

/// Loads the user address space `root` identified by `tlb`.
///
/// # Safety
/// `root` is the live root of the address space `tlb` names, and the
/// caller is the switch point that runs it next.
pub unsafe fn load_user(root: usize, tlb: &AsTlb) {
    if !enabled() {
        // SAFETY: the caller's contract.
        unsafe { legacy_load(root) };
        return;
    }
    without_interrupts(|| {
        let s = slots();
        crate::tlb::note_root(root as u64);
        // Pairs with the publisher's fence: see the module comment.
        core::sync::atomic::fence(Ordering::SeqCst);
        let generation = tlb.generation.load(Ordering::SeqCst);
        let cur = s.cur.load(Ordering::Relaxed);
        let stale = s.stale.load(Ordering::Relaxed);
        let hit = (0..NSLOTS).find(|&i| s.id[i].load(Ordering::Relaxed) == tlb.id);
        let (slot, flush) = match hit {
            Some(i) if stale & (1 << i) == 0 && s.generation[i].load(Ordering::Relaxed) >= generation => {
                if i == cur {
                    return; // loaded and fresh: no CR3 write at all
                }
                (i, false)
            }
            Some(i) => (i, true),
            None => {
                let i = victim(s, cur);
                s.id[i].store(tlb.id, Ordering::Relaxed);
                (i, true)
            }
        };
        if flush {
            s.generation[slot].store(generation, Ordering::Relaxed);
            s.stale.fetch_and(!(1 << slot), Ordering::Relaxed);
        }
        s.cur.store(slot, Ordering::Relaxed);
        let value = (root as u64 & ADDR) | (slot as u64 + 1) | if flush { 0 } else { NOFLUSH };
        // SAFETY: the caller's contract; PCIDE is on.
        unsafe { write_raw(value) };
        crate::tlb::note_loaded(root as u64);
        #[cfg(test)]
        LOADS.fetch_add(if flush { 1 << 32 } else { 1 }, Ordering::Relaxed);
    });
}

/// Loads the kernel root (PCID 0), flushing it only when a kernel-range
/// shootdown passed while it was not loaded.
///
/// # Safety
/// `root` is the kernel root.
pub unsafe fn load_kernel(root: usize) {
    // PCID 0 must only ever hold the kernel root's entries.
    #[cfg(not(test))]
    assert!(root == crate::state::get().kernel_root, "pcid: load_kernel of a user root");
    if !enabled() {
        // SAFETY: the caller's contract.
        unsafe { legacy_load(root) };
        return;
    }
    without_interrupts(|| {
        let s = slots();
        crate::tlb::note_root(root as u64);
        let flush = s.stale.fetch_and(!(1 << KERNEL), Ordering::Relaxed) & (1 << KERNEL) != 0;
        s.cur.store(KERNEL, Ordering::Relaxed);
        let value = (root as u64 & ADDR) | if flush { 0 } else { NOFLUSH };
        // SAFETY: the caller's contract; PCIDE is on.
        unsafe { write_raw(value) };
        crate::tlb::note_loaded(root as u64);
    });
}

/// A free slot, else the next round-robin one that is not loaded.
fn victim(s: &Slots, cur: usize) -> usize {
    if let Some(i) = (0..NSLOTS).find(|&i| s.id[i].load(Ordering::Relaxed) == 0) {
        return i;
    }
    let mut i = s.next.load(Ordering::Relaxed) % NSLOTS;
    if i == cur {
        i = (i + 1) % NSLOTS;
    }
    s.next.store((i + 1) % NSLOTS, Ordering::Relaxed);
    i
}

/// This CPU dropped the range of the shootdown `generation` of address space
/// `id` from its current PCID: if that is `id`'s slot and it reflected
/// every earlier generation, it now reflects `generation` too.
pub(crate) fn applied(id: u64, generation: u64) {
    if !enabled() {
        return;
    }
    let s = slots();
    let cur = s.cur.load(Ordering::Relaxed);
    if cur == KERNEL || s.id[cur].load(Ordering::Relaxed) != id {
        return;
    }
    let have = s.generation[cur].load(Ordering::Relaxed);
    if have.saturating_add(1) >= generation {
        s.generation[cur].store(have.max(generation), Ordering::Relaxed);
    }
}

/// A kernel range was dropped from the current PCID with `invlpg`: every
/// other PCID flushes on its next load.
pub(crate) fn kernel_range_done() {
    if !enabled() {
        return;
    }
    let s = slots();
    let cur = s.cur.load(Ordering::Relaxed);
    s.stale.fetch_or(ALL & !(1 << cur), Ordering::Relaxed);
}

/// Every TLB entry of every PCID is gone: nothing is stale any more.
pub(crate) fn all_flushed() {
    if enabled() {
        slots().stale.store(0, Ordering::Relaxed);
    }
}

/// The address space `tlb` dies: this CPU's slot for it is freed (other
/// CPUs' slots are recycled with a flush in time — its id never returns).
pub fn forget(tlb: &AsTlb) {
    if !enabled() {
        return;
    }
    without_interrupts(|| {
        let s = slots();
        let cur = s.cur.load(Ordering::Relaxed);
        for i in 0..NSLOTS {
            if i != cur && s.id[i].load(Ordering::Relaxed) == tlb.id {
                s.id[i].store(0, Ordering::Relaxed);
            }
        }
    });
}

/// Drops every TLB entry of every PCID, global ones included.
pub(crate) fn flush_all_contexts() {
    #[cfg(not(test))]
    {
        if invpcid() {
            // SAFETY: INVPCID type 2 (all contexts, globals included).
            unsafe { invpcid_op(2, 0, 0) };
        } else {
            use x86_64::registers::control::{Cr4, Cr4Flags};
            let cr4 = Cr4::read();
            // Any change of CR4.PGE drops every entry of every PCID.
            // SAFETY: PGE goes back to its value; nothing else changes.
            unsafe {
                Cr4::write(cr4 ^ Cr4Flags::PAGE_GLOBAL);
                Cr4::write(cr4);
            }
        }
    }
    all_flushed();
}

/// INVPCID with descriptor `(pcid, addr)`.
///
/// # Safety
/// INVPCID supported; ring 0.
#[cfg(not(test))]
unsafe fn invpcid_op(kind: u64, pcid: u64, addr: u64) {
    let desc: [u64; 2] = [pcid, addr];
    // SAFETY: the caller's contract; the descriptor lives on the stack.
    unsafe {
        core::arch::asm!(
            "invpcid {k}, [{d}]",
            k = in(reg) kind,
            d = in(reg) &desc,
            options(nostack, preserves_flags),
        );
    }
}

/// Today's load without PCID: record the root, write CR3 (flush).
///
/// # Safety
/// `root` is a live root and the caller's switch point.
unsafe fn legacy_load(root: usize) {
    crate::tlb::note_root(root as u64);
    // SAFETY: the caller's contract.
    unsafe { write_raw(root as u64 & ADDR) };
    crate::tlb::note_loaded(root as u64);
}

#[cfg(not(test))]
fn read_raw() -> u64 {
    let v: u64;
    // SAFETY: reading CR3 in ring 0 has no side effects.
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[cfg(not(test))]
unsafe fn write_raw(v: u64) {
    // SAFETY: the caller's contract.
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) v, options(nostack, preserves_flags)) };
}

/// Host tests: the last CR3 value written.
#[cfg(test)]
pub(crate) static LAST_CR3: AtomicU64 = AtomicU64::new(0);
/// Host tests: loads, low half without flush, high half with.
#[cfg(test)]
pub(crate) static LOADS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
unsafe fn write_raw(v: u64) {
    LAST_CR3.store(v, Ordering::Relaxed);
}

#[cfg(not(test))]
pub(crate) fn without_interrupts<R>(f: impl FnOnce() -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(f)
}

#[cfg(test)]
pub(crate) fn without_interrupts<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// One line for the boot log.
pub fn describe() -> &'static str {
    match (enabled(), invpcid()) {
        (true, true) => "pcid on, invpcid on",
        (true, false) => "pcid on, invpcid off",
        _ => "pcid off (every switch flushes)",
    }
}
