//! Native threads, independent of libposix. Reclaim a thread's stack and
//! TLS only after the kernel has delivered its exit notification.
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::tranche::{ROLE_SELF_AS, ROLE_TLS};
use nomad::{SysResult, cap, ipc, mem, sleep as ks, task, time, tls};

const PAGE: usize = 4096;
const STACK_MAX: usize = 32 * 1024 * 1024;
// Private range, away from libshared scratch and the filesystem windows.
// Room for 32 MiB stack (only what is touched takes memory), 16 MiB startup DSO TLS surplus, main TLS and TCB.
const BASE: usize = 0x0000_4400_0000_0000;
const STRIDE: usize = 64 * 1024 * 1024;
static SLOTS: AtomicU64 = AtomicU64::new(0);
const RW: Rights = Rights::READ.union(Rights::WRITE);

fn value(result: SysResult) -> Result<usize, u32> {
    match result {
        SysResult::Ok(v) => Ok(v),
        SysResult::Err(e) => Err(e),
    }
}

struct Region {
    slot: usize,
    aspace: CapHandle,
    stack: usize,
    tls_len: usize,
    #[cfg(feature = "c-abi")]
    registered_tp: Option<u64>,
}

impl Region {
    fn base(&self) -> usize {
        BASE + self.slot * STRIDE
    }
    fn stack_base(&self) -> usize {
        self.base() + PAGE
    }
    fn tls_base(&self) -> usize {
        self.base() + STACK_MAX + 2 * PAGE
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        #[cfg(feature = "c-abi")]
        if let Some(tp) = self.registered_tp.take() {
            unsafe { libshared::entry::unregister_thread_tls(tp) };
        }
        let stack_ok = self.stack == 0
            || matches!(
                mem::mem_unreserve(self.aspace, CapKind::Ref, self.stack_base(), self.stack),
                SysResult::Ok(_)
            );
        let tls_ok = self.tls_len == 0
            || matches!(
                mem::mem_unmap_kind(self.aspace, CapKind::Ref, self.tls_base(), self.tls_len),
                SysResult::Ok(_)
            );
        // Never reuse a slot if the kernel refused to remove a mapping.
        if stack_ok && tls_ok {
            SLOTS.fetch_and(!(1 << self.slot), Ordering::Release);
        }
    }
}

pub struct NativeThread {
    // Dropping a handle to a living thread must never unmap its stack.
    region: ManuallyDrop<Region>,
    tcb: CapHandle,
    ctx: CapHandle,
    death: CapHandle,
    id: usize,
}

impl NativeThread {
    /// The entry must consume `arg` and eventually call TASK_EXIT.
    /// On success the kernel owns the running context, not its mappings.
    pub unsafe fn spawn(stack: usize, entry: usize, arg: usize) -> Result<Self, u32> {
        let invalid = nomad::abi::code::BAD_ARGUMENT;
        let t = crate::tranche().ok_or(invalid)?;
        let pool = CapHandle(t.heap_pool().ok_or(invalid)?.handle as usize);
        let aspace = CapHandle(t.first(ROLE_SELF_AS).ok_or(invalid)?.handle as usize);
        let template = t
            .first(ROLE_TLS)
            .and_then(|e| tls::from_entry(&e))
            .unwrap_or(tls::Template::NONE);
        template.validate().map_err(|_| invalid)?;
        let stack = stack.max(PAGE).checked_add(PAGE - 1).ok_or(invalid)? & !(PAGE - 1);
        if stack > STACK_MAX {
            return Err(invalid);
        }
        let slot = loop {
            let old = SLOTS.load(Ordering::Acquire);
            let slot = (!old).trailing_zeros() as usize;
            if slot == 64 {
                return Err(invalid);
            }
            if SLOTS
                .compare_exchange_weak(old, old | 1 << slot, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break slot;
            }
        };
        let mut region = Region {
            slot,
            aspace,
            stack: 0,
            tls_len: 0,
            #[cfg(feature = "c-abi")]
            registered_tp: None,
        };
        value(mem::mem_reserve(
            pool,
            CapKind::Ref,
            aspace,
            CapKind::Ref,
            region.stack_base(),
            stack,
            RW,
        ))?;
        region.stack = stack;
        #[cfg(feature = "c-abi")]
        let prefix = libshared::entry::thread_tls_prefix();
        #[cfg(not(feature = "c-abi"))]
        let prefix: usize = 0;
        let tls_len = prefix.checked_add(template.region_len() as usize).ok_or(invalid)?;
        if tls_len > STRIDE - STACK_MAX - 2 * PAGE {
            return Err(invalid);
        }
        value(mem::mem_anon(
            pool,
            CapKind::Ref,
            aspace,
            CapKind::Ref,
            region.tls_base(),
            tls_len,
            RW,
        ))?;
        region.tls_len = tls_len;
        let ptr = region.tls_base() as *mut u8;
        let init = if template.filesz == 0 {
            &[]
        } else {
            unsafe {
                core::slice::from_raw_parts(template.vaddr as *const u8, template.filesz as usize)
            }
        };
        let tp = tls::fill_region(
            unsafe { core::slice::from_raw_parts_mut(ptr.add(prefix), tls_len - prefix) },
            (region.tls_base() + prefix) as u64,
            &template,
            init,
        )
        .map_err(|_| invalid)?;
        #[cfg(feature = "c-abi")]
        if unsafe { libshared::entry::register_thread_tls(
            core::slice::from_raw_parts_mut(ptr, tls_len),
            region.tls_base() as u64, tp,
        ) }.map_err(|_| invalid)? {
            region.registered_tp = Some(tp);
        }
        let death = CapHandle(value(ipc::ipc_channel_create(2))?);
        let tcb = match value(task::task_create(aspace, CapKind::Ref)) {
            Ok(h) => CapHandle(h),
            Err(e) => {
                let _ = cap::cap_destroy_owned(death);
                return Err(e);
            }
        };
        let ctx = match value(task::task_ctx_create(tcb, CapKind::Owned, 100)) {
            Ok(h) => CapHandle(h),
            Err(e) => {
                let _ = cap::cap_destroy_owned(tcb);
                let _ = cap::cap_destroy_owned(death);
                return Err(e);
            }
        };
        let start = (|| {
            value(task::task_tls(ctx, CapKind::Owned, tp as usize))?;
            value(task::task_ctx_regs(
                ctx,
                CapKind::Owned,
                entry,
                region.stack_base() + stack,
                arg,
                0,
            ))?;
            value(task::task_exit_bind(
                ctx,
                CapKind::Owned,
                death,
                CapKind::Owned,
                0,
            ))?;
            value(task::task_start(ctx, CapKind::Owned))
        })();
        if let Err(e) = start {
            let _ = task::task_kill(ctx, CapKind::Owned);
            let _ = cap::cap_destroy_owned(ctx);
            let _ = cap::cap_destroy_owned(tcb);
            let _ = cap::cap_destroy_owned(death);
            return Err(e);
        }
        Ok(Self {
            region: ManuallyDrop::new(region),
            tcb,
            ctx,
            death,
            id: tp as usize,
        })
    }

    pub fn id(&self) -> usize {
        self.id
    }

    pub fn poll_exit(&self) -> bool {
        matches!(
            ipc::ipc_try_recv_buf(self.death, CapKind::Owned, 0, 0).0,
            SysResult::Ok(_)
        )
    }

    pub fn wait_exit(&self) -> Result<(), u32> {
        loop {
            match ipc::ipc_recv_buf(self.death, CapKind::Owned, 0, 0).0 {
                SysResult::Err(nomad::abi::code::IPC_INTERRUPTED) => continue,
                r => return value(r).map(|_| ()),
            }
        }
    }

    /// Only call after successful wait_exit or poll_exit, which consumes
    /// the kernel's notification and proves the context is gone.
    pub unsafe fn reap(mut self) {
        let _ = cap::cap_destroy_owned(self.ctx);
        let _ = cap::cap_destroy_owned(self.tcb);
        let _ = cap::cap_destroy_owned(self.death);
        unsafe { ManuallyDrop::drop(&mut self.region) };
    }
}

/// Where the stack of the calling thread ends, if a [`NativeThread`] runs
/// on it: the main thread's is the loader's.
pub fn stack_limit() -> Option<usize> {
    let mark = 0u8;
    let slot = (&raw const mark).addr().checked_sub(BASE)? / STRIDE;
    (slot < u64::BITS as usize).then(|| BASE + slot * STRIDE + PAGE)
}

/// Whether the calling thread is a [`NativeThread`]. Its TLS tells, not
/// its stack: deep recursion may go on in a stack on the heap.
pub fn is_spawned() -> bool {
    let tp: usize;
    // Every thread's TLS block, the main one's too, holds its own address.
    unsafe { core::arch::asm!("mov {}, fs:[0]", out(reg) tp, options(nostack, preserves_flags, readonly)) };
    tp.checked_sub(BASE).is_some_and(|at| at / STRIDE < u64::BITS as usize)
}

pub fn sleep(duration: Duration) {
    if duration.is_zero() {
        return;
    }
    let Ok(now) = value(time::time_now()) else {
        return;
    };
    let Ok(freq) = value(time::time_freq()) else {
        return;
    };
    let ticks = duration
        .as_nanos()
        .saturating_mul(freq as u128)
        .div_ceil(1_000_000_000);
    let deadline = (now as u128)
        .saturating_add(ticks)
        .min((usize::MAX - 1) as u128) as usize;
    let Ok(h) = value(ks::sleep_handle_create()) else {
        // Resource exhaustion must not turn sleep into an early return.
        while value(time::time_now()).is_ok_and(|n| n < deadline) {
            let _ = task::task_yield();
        }
        return;
    };
    let h = CapHandle(h);
    while value(time::time_now()).is_ok_and(|n| n < deadline) {
        let _ = ks::sleep_wait_until(h, CapKind::Owned, deadline);
    }
    let _ = cap::cap_destroy_owned(h);
}
