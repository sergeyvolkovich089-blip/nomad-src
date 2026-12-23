//! Kernel stacks of tasks and idle CPUs: 16 KiB each, in an arena of their
//! own (PML4 slot 320, shared by every address space) with an unmapped page
//! below each. A stack that runs over hits that page; the double fault has
//! a stack of its own to say so ([`arch_x86::gdt::OwnStack`]).
//!
//! A slot is 32 KiB: the guard page, four pages of stack, three unmapped.
//!
//! A freed stack stays mapped and waits for the next task ([`READY`] of
//! them): a thread that starts and ends costs no page-table change and no
//! interrupt to the other CPUs. A stack above that number goes back to the
//! page manager; its slot is used again only when every CPU has confirmed
//! that it forgot the old translation — otherwise a task could run on two
//! different sets of frames at one address.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ksync::Mutex;
use memory_allocator::page_manager::{ALLOCATOR, order::Order};

use crate::boot::MAX_TASKS;

const ARENA_BASE: usize = 0xFFFF_A000_0000_0000;
const PML4_INDEX: usize = (ARENA_BASE >> 39) & 0x1FF;
const PAGE: usize = 4096;
const SLOT_PAGES: usize = 8;
const SLOT_BYTES: usize = SLOT_PAGES * PAGE;
const STACK_PAGES: usize = 4;
const STACK_ORDER: u8 = 2;
/// Every task and every idle CPU, and a few whose old translations a CPU
/// has not confirmed yet.
const SLOTS: usize = MAX_TASKS + 2 * arch_x86::percpu::MAX_CPUS;
/// Slots whose entries fill one page table.
const PER_TABLE: usize = 512 / SLOT_PAGES;
const TABLES: usize = SLOTS.div_ceil(PER_TABLE);
/// Free stacks kept mapped: 1 MiB at most.
const READY: usize = 64;

const _: () = assert!(TABLES < 512, "one page directory, its last entry is the last page's");
const _: () = assert!(1 << STACK_ORDER == STACK_PAGES && STACK_PAGES + 2 <= SLOT_PAGES);

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
/// PCD and PWT: UC in the kernel's PAT and in the power-on one.
const UNCACHED: u64 = 1 << 4 | 1 << 3;
const NO_EXECUTE: u64 = 1 << 63;
const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;

// ---------- Which slot ----------

const NONE: u16 = u16::MAX;

/// A chain of slots through [`Slots::next`].
#[derive(Clone, Copy)]
struct Chain {
    first: u16,
    last: u16,
    len: usize,
}

struct Slots<const N: usize> {
    next: [u16; N],
    /// The TLB epoch that must be confirmed before a vacant slot is mapped.
    epoch: [usize; N],
    /// Mapped stacks without an owner; the last freed goes first (its
    /// lines are still in the cache).
    ready: Chain,
    /// Unmapped slots, the oldest first.
    vacant: Chain,
    /// Slots from here on have never been used.
    fresh: usize,
}

impl<const N: usize> Slots<N> {
    const EMPTY: Chain = Chain { first: NONE, last: NONE, len: 0 };

    const fn new() -> Self {
        assert!(N < NONE as usize);
        Self { next: [NONE; N], epoch: [0; N], ready: Self::EMPTY, vacant: Self::EMPTY, fresh: 0 }
    }

    fn pop(next: &[u16; N], chain: &mut Chain) -> Option<usize> {
        let slot = chain.first;
        if slot == NONE {
            return None;
        }
        chain.first = next[slot as usize];
        if chain.first == NONE {
            chain.last = NONE;
        }
        chain.len -= 1;
        Some(slot as usize)
    }

    /// A mapped stack that nobody owns.
    fn take_ready(&mut self) -> Option<usize> {
        Self::pop(&self.next, &mut self.ready)
    }

    /// A slot to map a new stack in.
    fn take_vacant(&mut self, confirmed: impl Fn(usize) -> bool) -> Option<usize> {
        let first = self.vacant.first;
        if first != NONE && confirmed(self.epoch[first as usize]) {
            return Self::pop(&self.next, &mut self.vacant);
        }
        if self.fresh == N {
            return None;
        }
        self.fresh += 1;
        Some(self.fresh - 1)
    }

    /// Keeps a freed stack mapped; `false` — there are enough of them.
    fn keep(&mut self, slot: usize) -> bool {
        if self.ready.len == READY {
            return false;
        }
        self.next[slot] = self.ready.first;
        self.ready.first = slot as u16;
        self.ready.len += 1;
        true
    }

    /// The slot has no mapping since `epoch`.
    fn vacate(&mut self, slot: usize, epoch: usize) {
        self.epoch[slot] = epoch;
        self.next[slot] = NONE;
        match self.vacant.last {
            NONE => self.vacant.first = slot as u16,
            last => self.next[last as usize] = slot as u16,
        }
        self.vacant.last = slot as u16;
        self.vacant.len += 1;
    }
}

// ---------- The last page ----------

/// The entry (its address in the direct map) of [`LAST_PAGE`].
static LAST_ENTRY: AtomicUsize = AtomicUsize::new(0);
/// The directory's last 2 MiB; no slot reaches them.
const LAST_PAGE: usize = ARENA_BASE + 511 * 512 * PAGE;

/// Maps the uncached device page at `phys` for a panic, when nothing can be
/// allocated and no other CPU answers: the tables exist since boot, and the
/// address was never mapped, so no CPU remembers anything of it. Once; the
/// caller is alone and does not come back. `None` — boot has not got here.
pub fn map_last_page(phys: usize) -> Option<*mut u8> {
    let entry = LAST_ENTRY.swap(0, Ordering::AcqRel);
    if entry == 0 {
        return None;
    }
    // SAFETY: a live entry of our own table, taken once.
    unsafe { (entry as *mut u64).write_volatile(phys as u64 & ADDRESS | PRESENT | WRITABLE | UNCACHED | NO_EXECUTE) };
    // Serializes: the walk below sees the entry.
    arch_x86::regs::invlpg(LAST_PAGE);
    Some(LAST_PAGE as *mut u8)
}

// ---------- The arena ----------

struct Arena {
    slots: Slots<SLOTS>,
    /// Page tables (physical), made when the first slot of each is used; 0
    /// — not yet. They stay for ever.
    tables: [usize; TABLES],
    /// The page directory (physical).
    directory: usize,
}

static ARENA: Mutex<Arena> = Mutex::new(Arena { slots: Slots::new(), tables: [0; TABLES], directory: 0 });
static LIVE: AtomicBool = AtomicBool::new(false);

fn entry(table: usize, index: usize) -> *mut u64 {
    let pager = ALLOCATOR.get().expect("the page manager is up");
    (pager.virt(table) as *mut u64).wrapping_add(index)
}

fn new_table() -> Option<usize> {
    let pager = ALLOCATOR.get()?;
    let phys = pager.alloc_frames(1).ok()?.phys();
    // SAFETY: a frame of our own, covered by the direct map.
    unsafe { core::ptr::write_bytes(pager.virt(phys), 0, PAGE) };
    Some(phys)
}

/// Puts the arena into the kernel's root and into the address spaces the
/// bootloader has already built (later ones copy the kernel's half). Boot,
/// once, after the page manager.
pub fn init(kernel_cr3: u64, module_cr3s: &[u64]) -> bool {
    let (Some(upper), Some(directory), Some(last)) = (new_table(), new_table(), new_table()) else {
        return false;
    };
    ARENA.lock().directory = directory;
    // SAFETY: three empty tables of our own and live roots with a free slot;
    // no CPU has cached anything for it.
    unsafe {
        entry(directory, 511).write_volatile(last as u64 | PRESENT | WRITABLE);
        entry(upper, 0).write_volatile(directory as u64 | PRESENT | WRITABLE);
        for &root in core::iter::once(&kernel_cr3).chain(module_cr3s).filter(|&&root| root != 0) {
            entry((root & ADDRESS) as usize, PML4_INDEX).write_volatile(upper as u64 | PRESENT | WRITABLE);
        }
    }
    LAST_ENTRY.store(entry(last, 0) as usize, Ordering::Release);
    LIVE.store(true, Ordering::Release);
    true
}

impl Arena {
    /// The first entry of the slot's stack.
    fn entries(&mut self, slot: usize) -> Option<*mut u64> {
        let at = slot / PER_TABLE;
        if self.tables[at] == 0 {
            let table = new_table()?;
            self.tables[at] = table;
            // SAFETY: the entry was empty; the table is.
            unsafe { entry(self.directory, at).write_volatile(table as u64 | PRESENT | WRITABLE) };
        }
        Some(entry(self.tables[at], slot % PER_TABLE * SLOT_PAGES + 1))
    }

    /// Unmaps the slot's stack; its frames.
    fn unmap(&mut self, slot: usize) -> usize {
        let entries = self.entries(slot).expect("a mapped slot has its table");
        // SAFETY: the slot is ours (just freed), its stack is mapped.
        unsafe {
            let phys = entries.read_volatile() & ADDRESS;
            (0..STACK_PAGES).for_each(|page| entries.add(page).write_volatile(0));
            phys as usize
        }
    }
}

fn top_of(slot: usize) -> usize {
    ARENA_BASE + slot * SLOT_BYTES + (1 + STACK_PAGES) * PAGE
}

fn slot_of(top: usize) -> Option<usize> {
    let slot = top.checked_sub(ARENA_BASE)? / SLOT_BYTES;
    (slot < SLOTS && top_of(slot) == top).then_some(slot)
}

/// A kernel stack; the address of its top. `None` — no memory.
pub fn alloc() -> Option<usize> {
    if !LIVE.load(Ordering::Acquire) {
        return None;
    }
    if let Some(slot) = ARENA.lock().slots.take_ready() {
        return Some(top_of(slot));
    }
    let pager = ALLOCATOR.get()?;
    let phys = pager.alloc_frames(STACK_PAGES).ok()?.phys();
    // The frames come as their last owner left them, a program perhaps.
    // SAFETY: frames of our own, covered by the direct map.
    unsafe { core::ptr::write_bytes(pager.virt(phys), 0, STACK_PAGES * PAGE) };
    let mut arena = ARENA.lock();
    let slot = arena.slots.take_vacant(arch_x86::tlb::confirmed);
    let Some((slot, entries)) = slot.and_then(|slot| match arena.entries(slot) {
        Some(entries) => Some((slot, entries)),
        None => {
            arena.slots.vacate(slot, 0);
            None
        }
    }) else {
        drop(arena);
        release(phys);
        return None;
    };
    for page in 0..STACK_PAGES {
        // SAFETY: the slot is ours and unmapped, and no CPU remembers
        // anything of it; an absent entry is never cached, so there is
        // nothing to flush.
        unsafe {
            entries.add(page).write_volatile((phys + page * PAGE) as u64 | PRESENT | WRITABLE | NO_EXECUTE);
        }
    }
    Some(top_of(slot))
}

/// Takes a stack back. Nobody runs on it any more.
pub fn free(top: usize) {
    let Some(slot) = slot_of(top) else {
        crate::boot::trace_args(format_args!("kstack: {top:#x} is not the top of a kernel stack"));
        return;
    };
    let phys = {
        let mut arena = ARENA.lock();
        if arena.slots.keep(slot) {
            return;
        }
        arena.unmap(slot)
    };
    // The task may have run on any CPU. Nothing waits here: the frames can
    // go at once (no code uses the old address), the slot when all have
    // confirmed.
    arch_x86::tlb::broadcast_flush_kernel(top - (1 + STACK_PAGES) * PAGE, SLOT_BYTES);
    ARENA.lock().slots.vacate(slot, arch_x86::tlb::requested_epoch());
    release(phys);
}

fn release(phys: usize) {
    let (Some(pager), Ok(order)) = (ALLOCATOR.get(), Order::new(STACK_ORDER)) else {
        return;
    };
    if let Err(e) = pager.free_block_at(phys, order) {
        crate::boot::trace_args(format_args!("kstack: frames {phys:#x}: {e:?}"));
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn a_freed_stack_is_the_next_one_given() {
        let mut s = Slots::<100>::new();
        assert_eq!((s.take_ready(), s.take_vacant(|_| true)), (None, Some(0)));
        assert_eq!(s.take_vacant(|_| true), Some(1));
        assert!(s.keep(0) && s.keep(1));
        assert_eq!((s.take_ready(), s.take_ready(), s.take_ready()), (Some(1), Some(0), None));
        let kept = (0..100).filter(|&slot| s.keep(slot)).count();
        assert_eq!(kept, READY);
    }

    #[test]
    fn an_unconfirmed_slot_waits_while_there_are_others() {
        let mut s = Slots::<3>::new();
        let never = |_| false;
        let given: Vec<_> = (0..4).map(|_| s.take_vacant(never)).collect();
        assert_eq!(given, [Some(0), Some(1), Some(2), None]);
        s.vacate(1, 10);
        s.vacate(0, 20);
        assert_eq!(s.take_vacant(never), None, "better no stack than two behind one address");
        assert_eq!(s.take_vacant(|epoch| epoch <= 10), Some(1));
        assert_eq!(s.take_vacant(|epoch| epoch <= 10), None);
        s.vacate(1, 30);
        assert_eq!(s.take_vacant(|epoch| epoch <= 20), Some(0), "the oldest first");
        assert_eq!(s.take_vacant(|epoch| epoch <= 30), Some(1));
        assert_eq!((s.vacant.first, s.vacant.last, s.vacant.len), (NONE, NONE, 0));
    }

    #[test]
    fn only_a_top_names_a_slot() {
        for slot in [0, 1, PER_TABLE, SLOTS - 1] {
            let top = top_of(slot);
            assert_eq!(slot_of(top), Some(slot));
            assert_eq!(top % PAGE, 0);
            assert!([top - 8, top + PAGE, top - PAGE].iter().all(|&other| slot_of(other).is_none()));
        }
        assert_eq!((slot_of(0), slot_of(top_of(SLOTS))), (None, None));
    }
}
