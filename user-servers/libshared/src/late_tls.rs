//! Thread-local storage of the objects opened after startup.
//!
//! The startup objects' blocks lie beside every thread's pointer, laid
//! out before the first of them runs. A thread that already runs has no
//! room left there. So a later object gets a block of its own in each
//! thread, on the heap, when the thread first touches it
//! (`__tls_get_addr`). The block goes with the thread.
//!
//! Objects are never unloaded (`dlclose` keeps them), so the list of
//! modules only grows and is read without a lock. The blocks of one
//! thread are touched by that thread alone, and by whoever buries it.
//!
//! What runs at a thread's end is the language's business: a Rust library
//! has its own copy of `std`, which only sees the threads it started. The
//! memory of the block is freed, the values in it are not dropped.

use alloc::alloc::{alloc_zeroed, dealloc};
use alloc::boxed::Box;
use core::alloc::Layout;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::TlsState;

struct Module {
    id: u64,
    template: Box<[u8]>,
    layout: Layout,
    next: *mut Module,
}

/// The modules opened after startup.
pub struct Modules(AtomicPtr<Module>);

impl Modules {
    pub const fn new() -> Self {
        Modules(AtomicPtr::new(null_mut()))
    }

    fn find(&self, id: u64) -> Option<&Module> {
        // SAFETY: a module is complete before it is in the list, and stays
        // for the life of the process.
        let mut at = unsafe { self.0.load(Ordering::Acquire).as_ref() };
        while let Some(module) = at {
            if module.id == id {
                return Some(module);
            }
            at = unsafe { module.next.as_ref() };
        }
        None
    }

    /// Adds a relocated object's template, once. The callers take turns
    /// (they hold the loader's lock). `false`: a size no block can have.
    pub fn add(&self, id: u64, tls: &TlsState) -> bool {
        if self.find(id).is_some() {
            return true;
        }
        let layout = Layout::from_size_align(tls.memsz.max(1) as usize, tls.align.max(1) as usize);
        let Ok(layout) = layout else { return false };
        if tls.template.len() > layout.size() {
            return false;
        }
        let next = self.0.load(Ordering::Relaxed);
        let module = Module { id, template: tls.template.clone().into_boxed_slice(), layout, next };
        self.0.store(Box::into_raw(Box::new(module)), Ordering::Release);
        true
    }
}

struct Block {
    module: u64,
    memory: *mut u8,
    layout: Layout,
    next: *mut Block,
}

/// One thread's blocks: a word of its TCB page, which starts as zero.
#[repr(transparent)]
pub struct Blocks(AtomicPtr<Block>);

impl Blocks {
    #[cfg(test)]
    pub const fn new() -> Self {
        Blocks(AtomicPtr::new(null_mut()))
    }

    /// The blocks of the thread with the thread pointer `tp`.
    ///
    /// # Safety
    /// `tp` names a mapped TCB page, for as long as the answer is used.
    pub unsafe fn of<'a>(tp: u64) -> &'a Blocks {
        // SAFETY: the caller's contract; the word is aligned.
        unsafe { &*((tp + nomad::tls::LATE_BLOCKS) as *const Blocks) }
    }

    /// The address of `offset` in this thread's block of `module`, made on
    /// the first touch. `None`: no such module or offset, or no memory.
    ///
    /// # Safety
    /// Only the thread the blocks belong to calls this.
    pub unsafe fn address(&self, modules: &Modules, module: u64, offset: u64) -> Option<u64> {
        let first = self.0.load(Ordering::Relaxed);
        // SAFETY: the blocks are this thread's own.
        let mut at = unsafe { first.as_ref() };
        while let Some(block) = at {
            if block.module == module {
                return (offset < block.layout.size() as u64).then(|| block.memory as u64 + offset);
            }
            at = unsafe { block.next.as_ref() };
        }
        let known = modules.find(module)?;
        if offset >= known.layout.size() as u64 {
            return None;
        }
        // SAFETY: the size is not zero.
        let memory = unsafe { alloc_zeroed(known.layout) };
        if memory.is_null() {
            return None;
        }
        // SAFETY: the template is no longer than the block (`Modules::add`).
        unsafe { memory.copy_from_nonoverlapping(known.template.as_ptr(), known.template.len()) };
        let block = Block { module, memory, layout: known.layout, next: first };
        self.0.store(Box::into_raw(Box::new(block)), Ordering::Relaxed);
        Some(memory as u64 + offset)
    }

    /// Frees the blocks.
    ///
    /// # Safety
    /// The thread has ended, or never ran.
    pub unsafe fn free(&self) {
        let mut at = self.0.swap(null_mut(), Ordering::Acquire);
        while !at.is_null() {
            // SAFETY: `address` made both, and nobody else holds them.
            let block = unsafe { Box::from_raw(at) };
            unsafe { dealloc(block.memory, block.layout) };
            at = block.next;
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    fn tls(template: &[u8], memsz: u64, align: u64) -> TlsState {
        TlsState { template: template.to_vec(), memsz, align, base: None }
    }

    unsafe fn bytes(at: u64, len: usize) -> Vec<u8> {
        unsafe { core::slice::from_raw_parts(at as *const u8, len) }.to_vec()
    }

    #[test]
    fn every_thread_gets_a_block_of_its_own() {
        static MODULES: Modules = Modules::new();
        assert!(MODULES.add(7, &tls(&[1, 2, 3], 64, 64)));
        assert!(MODULES.add(9, &tls(&[], 8, 8)));
        assert!(MODULES.add(7, &tls(&[5], 64, 64)), "once is enough");
        let run = || {
            let blocks = Blocks::new();
            unsafe {
                let at = blocks.address(&MODULES, 7, 0).unwrap();
                assert_eq!(at % 64, 0);
                assert_eq!(bytes(at, 5), [1, 2, 3, 0, 0]);
                (at as *mut u8).write(99);
                assert_eq!(blocks.address(&MODULES, 9, 4).map(|a| bytes(a, 4)), Some(alloc::vec![0; 4]));
                assert_eq!(blocks.address(&MODULES, 7, 1), Some(at + 1), "the same block again");
                assert_eq!(bytes(at, 1), [99]);
                blocks.free();
            }
        };
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(run);
            }
        });
    }

    #[test]
    fn what_is_not_there_has_no_address() {
        let modules = Modules::new();
        assert!(modules.add(1, &tls(&[1], 8, 8)));
        assert!(!modules.add(2, &tls(&[1, 2], 1, 1)), "a template longer than its block");
        assert!(!modules.add(3, &tls(&[], 8, 3)));
        let blocks = Blocks::new();
        unsafe {
            assert_eq!(blocks.address(&modules, 1, 8), None);
            assert_eq!(blocks.address(&modules, 2, 0), None);
            assert!(blocks.address(&modules, 1, 7).is_some());
            assert_eq!(blocks.address(&modules, 1, 8), None, "past the end of a block that is there");
            blocks.free();
            blocks.free();
        }
    }
}
