//! `PANIC_WRITE`: the register store the kernel does first when it dies
//! ([`crate::abi::SYS_PANIC_WRITE`]).
use crate::abi::CapKind;
use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::SysError;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use system_types::capability::Rights;
use system_types::traits::arch::Arch;

const PAGE: usize = 4096;

/// A store of `size` bytes (1, 2, 4 or 8) at `phys`, aligned by `size`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Store {
    pub phys: usize,
    pub size: usize,
    pub value: u64,
}

/// The record. The panic reads it without the lock: whoever held it has
/// been stopped.
pub struct PanicWrite {
    change: ksync::Mutex<()>,
    phys: AtomicUsize,
    value: AtomicU64,
    /// 0 — no record: also while the other two change.
    size: AtomicUsize,
}

impl PanicWrite {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            change: ksync::Mutex::new(()),
            phys: AtomicUsize::new(0),
            value: AtomicU64::new(0),
            size: AtomicUsize::new(0),
        }
    }

    /// The store to do. For the CPU that is left alone after a panic.
    pub fn get(&self) -> Option<Store> {
        let size = self.size.load(Ordering::Acquire);
        (size != 0).then(|| Store {
            phys: self.phys.load(Ordering::Relaxed),
            size,
            value: self.value.load(Ordering::Relaxed),
        })
    }

    fn set(&self, store: Store) {
        let _change = self.change.lock();
        self.size.store(0, Ordering::SeqCst);
        self.phys.store(store.phys, Ordering::SeqCst);
        self.value.store(store.value, Ordering::SeqCst);
        self.size.store(store.size, Ordering::SeqCst);
    }

    /// Forgets the record if it lies in `[base, base + len)`.
    fn forget(&self, base: usize, len: usize) {
        let _change = self.change.lock();
        if self.phys.load(Ordering::SeqCst).wrapping_sub(base) < len {
            self.size.store(0, Ordering::SeqCst);
        }
    }
}

impl<'a, A: Arch> Syscall<'a, A> {
    /// `PANIC_WRITE(range, OWNED, offset, size, value)`.
    pub(crate) fn panic_write(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let [handle, kind, offset, size, value, _] = *args;
        let record = self.panic_write.ok_or(SysError::Unavailable)?;
        if CapKind::from_arg(kind) != Some(CapKind::Owned) {
            return Err(SysError::BadArgument);
        }
        let (object, base, pages, ..) = self.frame_range(ctx, handle, CapKind::Owned, Rights::WRITE)?;
        if !self.frames.is_device(object) {
            return Err(SysError::BadArgument);
        }
        let (base, len) = (base.as_usize(), pages * PAGE);
        if size == 0 {
            record.forget(base, len);
            return Ok(0);
        }
        // Aligned, so it does not cross a page.
        let fits = matches!(size, 1 | 2 | 4 | 8)
            && offset % size == 0
            && offset.checked_add(size).is_some_and(|end| end <= len)
            && (size == 8 || value >> (size * 8) == 0);
        if !fits {
            return Err(SysError::BadArgument);
        }
        record.set(Store { phys: base + offset, size, value: value as u64 });
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi;
    use crate::mock::{Ctx, frame, setup};
    use crate::syserr::{code, decode_error};
    use system_types::capability::CapabilityData;
    use system_types::frames::CacheAttr;
    use system_types::kobject::FrameRangeKObj;
    use system_types::traits::vm::PhysicalAddress;

    const BAR: usize = 0xF000_0000;

    fn owned(c: &Ctx, object: usize) -> usize {
        let data = CapabilityData::new(object);
        c.env.procs.with_process(c.pid, |p| p.insert_owned::<FrameRangeKObj>(data).unwrap().handle()).unwrap()
    }

    fn device(c: &Ctx, base: usize, pages: usize) -> usize {
        owned(c, c.env.frames.seed_mmio(PhysicalAddress::new(base), pages, CacheAttr::Uc).unwrap())
    }

    /// The call's error, or `None`.
    fn call(c: &Ctx, record: &PanicWrite, args: [usize; 5]) -> Option<u32> {
        let sc = c.env.syscall().with_panic_write(record);
        let [a, b, d, e, f] = args;
        let mut frame = frame(abi::SYS_PANIC_WRITE, [a, b, d, e, f, 0]);
        sc.dispatch(&c.env.ctx(c.task, c.pid), &mut frame, &mut c.env.queue.lock());
        decode_error(frame.result)
    }

    #[test]
    fn the_last_record_is_the_one_a_panic_does() {
        let (c, record) = (setup(), PanicWrite::new());
        let bar = device(&c, BAR, 4);
        assert_eq!(record.get(), None);
        assert_eq!(call(&c, &record, [bar, abi::CAP_KIND_OWNED, 0x1014, 1, 0]), None);
        assert_eq!(record.get(), Some(Store { phys: BAR + 0x1014, size: 1, value: 0 }), "zero is a value");
        assert_eq!(call(&c, &record, [bar, abi::CAP_KIND_OWNED, 0x3FF8, 8, usize::MAX]), None);
        assert_eq!(record.get(), Some(Store { phys: BAR + 0x3FF8, size: 8, value: u64::MAX }));
    }

    #[test]
    fn a_range_forgets_only_its_own_record() {
        let (c, record) = (setup(), PanicWrite::new());
        let (a, b) = (device(&c, BAR, 1), device(&c, BAR + PAGE, 1));
        assert_eq!(call(&c, &record, [a, abi::CAP_KIND_OWNED, 0, 0, 0]), None, "nothing to forget is no error");
        assert_eq!(call(&c, &record, [b, abi::CAP_KIND_OWNED, 0, 4, 7]), None);
        assert_eq!(call(&c, &record, [a, abi::CAP_KIND_OWNED, 0, 0, 0]), None);
        assert!(record.get().is_some(), "another card left");
        assert_eq!(call(&c, &record, [b, abi::CAP_KIND_OWNED, 0, 0, 0]), None);
        assert_eq!(record.get(), None);
    }

    #[test]
    fn a_store_outside_its_range_or_cut_short_is_refused() {
        let (c, record) = (setup(), PanicWrite::new());
        let bar = device(&c, BAR, 1);
        for (offset, size, value) in [
            (PAGE, 1, 0),
            (PAGE - 4, 8, 0),
            (usize::MAX, 1, 0),
            (usize::MAX - 7, 8, 0),
            (1, 2, 0),
            (0, 3, 0),
            (0, 16, 0),
            (0, 1, 0x100),
            (0, 4, 1 << 32),
        ] {
            let got = call(&c, &record, [bar, abi::CAP_KIND_OWNED, offset, size, value]);
            assert_eq!(got, Some(code::BAD_ARGUMENT), "{offset:#x} {size} {value:#x}");
        }
        assert_eq!(record.get(), None);
    }

    #[test]
    fn only_the_owner_of_device_memory_sets_it() {
        let (c, record) = (setup(), PanicWrite::new());
        let bar = device(&c, BAR, 1);
        // What a driver holds: a reference to the same registers.
        let mut mint = frame(abi::SYS_CAP_MINT, [bar, abi::CAP_KIND_OWNED, (Rights::READ | Rights::WRITE).bits() as usize, 0, 0, 0]);
        c.env.syscall().dispatch(&c.env.ctx(c.task, c.pid), &mut mint, &mut c.env.queue.lock());
        assert_eq!(decode_error(mint.result), None);
        assert_eq!(call(&c, &record, [mint.result, abi::CAP_KIND_REF, 0, 1, 0]), Some(code::BAD_ARGUMENT));
        // A firmware table is memory.
        let table = c.env.frames.seed_mmio(PhysicalAddress::new(0x7000), 1, CacheAttr::Wb).unwrap();
        assert_eq!(call(&c, &record, [owned(&c, table), abi::CAP_KIND_OWNED, 0, 1, 0]), Some(code::BAD_ARGUMENT));
        assert_eq!(call(&c, &record, [c.aspace, abi::CAP_KIND_OWNED, 0, 1, 0]), Some(code::BAD_CAP_TYPE));
        assert_eq!(record.get(), None);
    }

    #[test]
    fn without_the_seam_the_call_is_unavailable() {
        let c = setup();
        let mut frame = frame(abi::SYS_PANIC_WRITE, [0; 6]);
        c.env.syscall().dispatch(&c.env.ctx(c.task, c.pid), &mut frame, &mut c.env.queue.lock());
        assert_eq!(decode_error(frame.result), Some(code::UNAVAILABLE));
    }
}
