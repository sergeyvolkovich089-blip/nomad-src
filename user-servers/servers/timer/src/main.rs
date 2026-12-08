//! srv-timer — the userspace timer server (docs/servers.md §9): the
//! machine's clock source behind the backend-neutral [`clock::Clock`]
//! seam, one sorted deadline list, one park point. The kernel owns no
//! timer (the seL4 decision) — this server is the timeouts' home: the
//! composition is a deadline notification on the client's own channel,
//! and the re-checking loop is the client's.
//!
//! ## The run loop (the nomad port)
//!
//! One park point: the service **doorbell** (the boot tranche's
//! `ROLE_DOORBELL`, parked by [`nomad::server::ServerLoop`] inside
//! [`srv_timer::serve::run`]). Requests arrive as ring frames +
//! doorbell words; the handler answers through the session's reply
//! lane. The expiry pass runs on every request boundary (the IRQ note
//! below); the expiry delivery is one word on the client's conveyed
//! channel ref — the message word is the fired deadline, the ref's own
//! mint badge is the client's tag correlation (the client mints its
//! notify sender per SLEEP with `badge = tag`).
//!
//! ## The birthright tranche
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the clock block's mapping) |
//! | `ROLE_DOORBELL` | the service channel (the loop parks here) |
//! | `ROLE_MMIO` | the HPET block (badge = the physical base, aux = pages) |
//! | `ROLE_IRQ` | the timer line (badge = the GSI) — held for the demux round |
//! | `ROLE_POOL` | the memory pool — v1 draws nothing (the smoke heap below) |
//! | `ROLE_PARENT` | the supervisor's lane (the reporting round's) |
//!
//! The v1 backend facts come from the tranche itself (the `timer.*`
//! vars window is the coordinator round's conveyance — see `vars`):
//! the crate knows exactly one x86 backend (`hpet`), the block's span
//! is `ROLE_MMIO`, the line is `ROLE_IRQ`'s badge. Fail-closed: a
//! missing role is a boot refusal, never a guess.
//!
//! ## The IRQ plane, honestly
//!
//! KERNEL GAP (PORT.md, the IRQ plane): the demux worker — a second
//! context that `SLEEP_WAIT`s the bound line and forwards `IRQ`
//! doorbell words — is not spawned in v1; until it is, the expiry pass
//! runs on every request boundary (a TIME_NOW poll or a fresh SLEEP
//! observes due deadlines). The tranche's `ROLE_IRQ` cap is held for
//! that round: nomad binds lines to sleep handles, not channels, so a
//! single-threaded server cannot both park on its doorbell and wake on
//! the line.
//!
//! ## Exit codes (the supervisor's vocabulary)
//!
//! | code | why |
//! |---|---|
//! | 1 | the birthright contract was violated (the tranche is missing a role) |
//! | 2 | the clock block refused its bring-up (not a representable clock) |
//! | 3 | a kernel effect refused (the block's mapping) |
//! | 4+ | the loop's error word (0x100 + a kernel code, 0x2xx a transport code) |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};
use srv_timer::clock::{HpetClock, HpetRegs};
use srv_timer::serve::DeadlineServer;
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::SysResult;

/// The smoke's heap: a static bump arena (the disk server's
/// convention — the deadline list's records). The real heap seam — a
/// `GlobalAlloc` over the birthright pool's mapped frames — lands with
/// the heap-grant work; 64 KiB covers the deadline list generously.
const HEAP_SIZE: usize = 64 * 1024;

struct Bump {
    offset: AtomicUsize,
    arena: UnsafeCell<[u8; HEAP_SIZE]>,
}

// SAFETY: the arena is accessed only through the atomic-offset bump.
unsafe impl Sync for Bump {}

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the arena raw pointer is dereferenced only here, under
        // the atomic-offset bump: single-owner mutation, no aliasing.
        unsafe {
            let arena = &mut *self.arena.get();
            let align = layout.align().max(1);
            let mut old = self.offset.load(Ordering::Relaxed);
            loop {
                let aligned = (old + align - 1) & !(align - 1);
                let next = match aligned.checked_add(layout.size()) {
                    Some(next) if next <= arena.len() => next,
                    _ => return core::ptr::null_mut(),
                };
                match self.offset.compare_exchange_weak(
                    old,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return arena.as_mut_ptr().add(aligned),
                    Err(seen) => old = seen,
                }
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Bump: freed memory is reclaimed wholesale by the pool-backed
        // allocator (the seam above).
    }
}

#[global_allocator]
static HEAP_ALLOC: Bump = Bump {
    offset: AtomicUsize::new(0),
    arena: UnsafeCell::new([0; HEAP_SIZE]),
};

/// Fail-fast: a capability server has nothing to unwind into.
#[cfg_attr(not(test), panic_handler)]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    // The ring keeps the words (the honest nomad v1 — PORT.md's
    // missing `SYS_LOG`), then the loud fault.
    nomad::log::log(b"tmr: panic");
    if let Some(loc) = info.location() {
        let mut tag: [u8; 32] = *b"tmr: panic at line=XXXX.........";
        hex_into(&mut tag[19..23], loc.line() as u64);
        nomad::log::log(&tag);
    }
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

/// Writes `v` as lowercase hex into `out`, right-aligned (the renderer
/// every server's boot tags share).
fn hex_into(out: &mut [u8], v: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let n = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = DIGITS[((v >> ((n - 1 - i) * 4)) & 0xF) as usize];
    }
}

/// One boot-log line from a fixed 32-byte template (no formatting at
/// boot; the ring's budget is the discipline).
fn say(tag: &[u8]) {
    let mut line = [0u8; 32];
    let n = tag.len().min(32);
    line[..n].copy_from_slice(&tag[..n]);
    nomad::log::log(&line);
}

/// Task exit: `TASK_EXIT` (the nomad kill path — the supervisor's
/// `TASK_EXIT_BIND` watch fires, the process tears down).
fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize);
}

/// The boot failure's voice: the tag rides the log ring, then the exit
/// with its code.
fn boot_fail(tag: &[u8], code: u64) -> ! {
    say(tag);
    exit(code);
}

/// Where the clock block maps: the device-window territory between
/// the loader's fixed area (the tranche page ends at
/// `0x2_0000_3000`) and the server's own window arena
/// (`loader::layout::WINDOW_BASE..` belongs to
/// [`nomad::server::ServerLoop`]'s session rings) — a pinned device
/// register file lives below the arena, never inside it.
const CLOCK_WINDOW: u64 = 0x0000_0002_1000_0000;

/// The one x86 backend this crate knows (the closed dictionary's only
/// word on this world — the ARM `gt` backend is the port's next).
const BACKEND_HPET: &str = "hpet";

/// The tranche's device authority, parsed and mapped.
struct ClockAuthority {
    doorbell: CapHandle,
    as_cap: CapHandle,
    /// The HPET block's mapped window (register-file access).
    window: u64,
    /// The timer line's GSI (`ROLE_IRQ`'s badge — the bring-up's
    /// routing word; under `CONF_LEGACY` the hardware hard-routes
    /// timer 0 to the i8254's line regardless).
    gsi: u64,
    /// The line cap, held for the demux-worker round (the honest IRQ
    /// note in the module docs).
    irq: CapHandle,
}

/// Parses the birthright tranche (`arg0`'s page) and maps the clock
/// block. Fail-closed: a missing role or a refused mapping is a boot
/// refusal, never a guess.
fn bring_up_tranche(tranche_va: usize) -> Option<ClockAuthority> {
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let tranche = nomad::tranche::Tranche::parse(page)?;
    let as_cap = CapHandle(tranche.first(nomad::tranche::ROLE_SELF_AS)?.handle as usize);
    let doorbell = CapHandle(tranche.first(nomad::tranche::ROLE_DOORBELL)?.handle as usize);
    // The clock block: the first MMIO span (the only one the timer's
    // role conveys; badge = the physical base, aux = the page count).
    let hpet = tranche.first(nomad::tranche::ROLE_MMIO)?;
    // The span's page count (the tranche's aux word) bounds the
    // mapping; one page is the HPET's own register file, the spec's
    // 1024-byte block padded to its frame.
    let _pages = hpet.aux.max(1);
    if let SysResult::Err(_) = nomad::mem::mem_map(
        CapHandle(hpet.handle as usize),
        CapKind::Ref,
        as_cap,
        CapKind::Ref,
        CLOCK_WINDOW as usize,
        Rights::READ.union(Rights::WRITE),
    ) {
        return None;
    }
    // The line: the GSI rides the role's badge.
    let irq_entry = tranche.first(nomad::tranche::ROLE_IRQ)?;
    Some(ClockAuthority {
        doorbell,
        as_cap,
        window: CLOCK_WINDOW,
        gsi: irq_entry.badge,
        irq: CapHandle(irq_entry.handle as usize),
    })
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // The loader's start arguments: arg0 = the tranche page's VA,
    // arg1 = the self-AS handle (the same word the tranche's
    // `ROLE_SELF_AS` entry records — the tranche is the authority).
    say(b"tmr: up (nomad tranche)");

    let Some(auth) = bring_up_tranche(arg0) else {
        boot_fail(b"tmr: tranche incomplete......", 1);
    };

    synchronize_rtc(arg0, &auth);

    // The backend chooser: one world per crate build — the tranche's
    // MMIO span is the HPET block by the spawner's role grant (the
    // `timer.backend` variable's "hpet" word, restated by the
    // boot-protocol round that publishes the vars window).
    let _ = BACKEND_HPET;
    let regs = HpetRegsReal { window: auth.window };
    let mut clock = match HpetClock::bring_up(regs, auth.gsi) {
        Ok(c) => c,
        Err(_) => boot_fail(b"tmr: clock bring-up refused..", 2),
    };

    // The IRQ plane, landed (PORT.md's gap closed — the demux worker):
    // a second context SLEEP_WAITs the conveyed `ROLE_IRQ` line and
    // forwards `IRQ` doorbell words to this loop (the line's badge —
    // the GSI — rides the word; the loop's `Handler::irq` branch runs
    // the expiry pass). The worker is a throughput lane, never a
    // dependency: a refused spawn logs and degrades to the old
    // request-boundary discipline (the expiry pass still runs there).
    {
        let lines = [nomad::demux::DemuxLine {
            cap: auth.irq,
            kind: CapKind::Ref,
            line: auth.gsi,
        }];
        let plan = nomad::demux::SpawnPlan {
            as_cap: auth.as_cap,
            as_kind: CapKind::Ref,
            doorbell: auth.doorbell,
            doorbell_kind: CapKind::Ref,
            lines: &lines,
            prio: nomad::demux::DEFAULT_PRIO,
            tick: None,
        };
        if nomad::demux::spawn(&mut nomad::demux::RealDemuxSys, &plan).is_err() {
            say(b"tmr: demux refused, poll discipline");
        }
    }

    // The server over the real seams: the deadline list, the conveyed-
    // channel delivery, the loop (its error word is the supervisor's
    // cue — 4+ in the module docs' table).
    let mut server = DeadlineServer::new();
    let code = srv_timer::serve::run(
        &mut server,
        &mut clock,
        NotifyReal,
        auth.doorbell,
        auth.as_cap,
    );
    say(b"tmr: run returned an error");
    exit(code as u64);
}

/// Sample the platform RTC once, then let the kernel advance UTC from TSC.
fn synchronize_rtc(tranche_va: usize, auth: &ClockAuthority) {
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        return;
    };
    let rtc = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|entry| entry.badge == platabi::RTC_SERVICE_BRAND);
    let (Some(rtc), Some(pool), Some(clock)) = (
        rtc,
        tranche.first(nomad::tranche::ROLE_POOL),
        tranche.first(nomad::tranche::ROLE_MMIO),
    ) else {
        say(b"tmr: RTC role unavailable");
        return;
    };
    let mut session = match nomad::session::ClientSession::connect_conveyed(
        CapHandle(rtc.handle as usize),
        CapKind::Ref,
        CapHandle(pool.handle as usize),
        auth.as_cap,
        0x0000_0002_2000_0000,
    ) {
        Ok(session) => session,
        Err(_) => {
            say(b"tmr: RTC connect failed");
            return;
        }
    };
    let mut msg = nomad::wire::MsgRegs::invocation(
        rtc.handle,
        [platabi::RTC_OP_GET, 1, 0, 0],
        [platabi::VOID_CAP; 4],
    );
    let mut reply_caps = [CapHandle(platabi::VOID_CAP as usize); 4];
    let result = session.call(
        &mut msg,
        &[CapHandle(platabi::VOID_CAP as usize); 4],
        &mut reply_caps,
    );
    let ticks = nomad::time::time_now();
    for cap in reply_caps {
        if cap.0 != platabi::VOID_CAP as usize {
            let _ = nomad::cap::cap_destroy(cap);
        }
    }
    let Some(ns) = msg.r[3].checked_mul(1_000_000_000) else {
        return;
    };
    if !matches!(result, Ok(0)) || msg.r[1] != 1 || msg.r[2] != platabi::PLAT_OK {
        say(b"tmr: RTC read failed");
        return;
    }
    if let SysResult::Ok(ticks) = ticks {
        match nomad::time::time_set_realtime(
            CapHandle(clock.handle as usize),
            CapKind::Ref,
            ns,
            ticks as u64,
        ) {
            SysResult::Ok(_) => say(b"tmr: UTC synchronized from RTC"),
            SysResult::Err(_) => say(b"tmr: UTC publication failed"),
        }
    }
}

/// The real register-file seam: the mapped window's volatile access
/// (the clock backend's adapter — the crate's `HpetRegs`).
struct HpetRegsReal {
    window: u64,
}

impl HpetRegs for HpetRegsReal {
    fn r32(&mut self, offset: u64) -> u32 {
        // SAFETY: the window covers the block; every access is a
        // volatile 32-bit read at a spec offset.
        unsafe { core::ptr::read_volatile((self.window + offset) as *const u32) }
    }

    fn w32(&mut self, offset: u64, value: u32) {
        // SAFETY: see `r32`.
        unsafe { core::ptr::write_volatile((self.window + offset) as *mut u32, value) }
    }

    fn r64(&mut self, offset: u64) -> u64 {
        // SAFETY: see `r32`; the HPET's 64-bit registers are
        // dword-pair aligned by the spec.
        unsafe { core::ptr::read_volatile((self.window + offset) as *const u64) }
    }

    fn w64(&mut self, offset: u64, value: u64) {
        // SAFETY: see `r64`.
        unsafe { core::ptr::write_volatile((self.window + offset) as *mut u64, value) }
    }
}

/// The real notify seam: the expiry's delivery is one word on the
/// client's conveyed channel ref (`IPC_SEND`) plus the conveyed-cap
/// retire (`CAP_DESTROY` — the record's death spends the slot the
/// SLEEP's cap train moved into this table).
struct NotifyReal;

impl srv_timer::serve::NotifySeam for NotifyReal {
    fn notify(&mut self, ep_cap: u64, tag: u64, deadline: u64) -> Result<(), u64> {
        // The tag needs no word of its own: the client mints its
        // notify sender per SLEEP with `badge = tag`, and the badge
        // rides every send on the ref — the correlation is the cap's
        // own identity (the old `r1 = tag` word's replacement).
        let _ = tag;
        match nomad::ipc::ipc_send(CapHandle(ep_cap as usize), CapKind::Ref, deadline as usize) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn retire_ep(&mut self, ep_cap: u64) {
        // The conveyed slot frees; the kernel's answer is not ours to
        // act on — a refusal means the ref is already gone (a stale
        // word, a revoked original), which is the retire's own goal.
        let _ = nomad::cap::cap_destroy(CapHandle(ep_cap as usize));
    }
}
