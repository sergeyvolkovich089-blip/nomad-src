//! smoke-auth — the AUTH-REMOTE smoke's client (BRIEF-5 §4): one
//! `LOGON` over the session plane to srv-auth's door, then the
//! verdict marker through drv-serial (the GIO-stream) to COM1 — the
//! QEMU smoke's observable signal (`-serial stdio`).
//!
//! ## The wiring
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the ring's and frames' maps) |
//! | `ROLE_SERVICE` | the `asrv`-branded connect grant to srv-auth's door; the `gio`-branded grant to drv-serial's door, or the `devs`-branded grant to SRV.Dev's door (the serial lane via `CLAIM_CLASS(stream)`); optional `rtcs`/`pwrs` grants to the platform roles (the epilogue: the wall clock on the log, then the power-off that ends the stand) |
//! | `ROLE_POOL` | the frame pool — the credential frame and the marker frame |
//!
//! The logon: `sergey`/`s3cret` (the stand-facts manifest's own
//! record — the smoke's baked word). The verdict: `AUTH-SMOKE-OK`
//! when the LOGON answers `AUTH_OK`, `AUTH-SMOKE-FAIL` otherwise
//! (the honest word, never a silent death).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

// The bin's heap (the session machinery's own small allocations —
// the same bump discipline every auth bin rides).
const HEAP_SIZE: usize = 16 * 1024;

struct Bump {
    offset: core::sync::atomic::AtomicUsize,
    arena: core::cell::UnsafeCell<[u8; HEAP_SIZE]>,
}

// SAFETY: the arena is accessed only through the atomic-offset bump.
unsafe impl core::marker::Sync for Bump {}

unsafe impl core::alloc::GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        unsafe {
            let arena = &mut *self.arena.get();
            let align = layout.align().max(1);
            let mut old = self.offset.load(core::sync::atomic::Ordering::Relaxed);
            loop {
                let aligned = (old + align - 1) & !(align - 1);
                let next = match aligned.checked_add(layout.size()) {
                    Some(next) if next <= arena.len() => next,
                    _ => return core::ptr::null_mut(),
                };
                match self.offset.compare_exchange_weak(
                    old,
                    next,
                    core::sync::atomic::Ordering::Relaxed,
                    core::sync::atomic::Ordering::Relaxed,
                ) {
                    Ok(_) => return arena.as_mut_ptr().add(aligned),
                    Err(seen) => old = seen,
                }
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: core::alloc::Layout) {}
}

#[global_allocator]
static HEAP: Bump = Bump {
    offset: core::sync::atomic::AtomicUsize::new(0),
    arena: core::cell::UnsafeCell::new([0u8; HEAP_SIZE]),
};

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::session::ClientSession;
use nomad::wire::MsgRegs;
use nomad::SysResult;

/// Each service has its own ring and payload page.
const AUTH_RING_VA: u64 = 0x0000_0002_4000_0000;
const SERIAL_RING_VA: u64 = 0x0000_0002_4000_2000;
const RTC_RING_VA: u64 = 0x0000_0002_4000_4000;
const POWER_RING_VA: u64 = 0x0000_0002_4000_6000;
/// The device objects' span (libdevice's rings and buffers).
const DEVICE_SPAN_VA: u64 = 0x0000_0002_4800_0000;
const DEVICE_SPAN_LEN: u64 = 0x0010_0000;
const CRED_FRAME_VA: u64 = 0x0000_0002_5000_0000;
const MARKER_FRAME_VA: u64 = 0x0000_0002_5000_1000;

/// The smoke's logon record (the stand-facts manifest's own word).
const PRINCIPAL: &[u8] = b"sergey";
const PASSWORD: &[u8] = b"s3cret";

/// The verdict markers (the QEMU `-serial stdio` signal).
const MARKER_OK: &[u8] = b"AUTH-SMOKE-OK\n";
const MARKER_FAIL: &[u8] = b"AUTH-SMOKE-FAIL\n";

fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize);
}

#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"smoke-auth: panic");
    // The panic IS the fail verdict — the marker rides the wire even
    // here (the smoke's honest word).
    exit(8)
}

/// Draws and maps a page for the client and mints the ref sent to the service.
fn frame_at(pool_cap: u64, as_cap: CapHandle, va: u64) -> Option<u64> {
    let frame = match nomad::mem::mem_alloc_kind(CapHandle(pool_cap as usize), CapKind::Ref, 0) {
        SysResult::Ok(h) => h as u64,
        SysResult::Err(_) => return None,
    };
    match nomad::mem::mem_map(
        CapHandle(frame as usize),
        CapKind::Owned,
        as_cap,
        CapKind::Ref,
        va as usize,
        Rights::READ.union(Rights::WRITE),
    ) {
        SysResult::Ok(_) => nomad::cap::cap_mint(
            CapHandle(frame as usize),
            CapKind::Owned,
            Rights::READ.union(Rights::MAP).union(Rights::TRANSFER),
            0,
        )
        .ok()
        .map(|handle| handle as u64),
        SysResult::Err(_) => None,
    }
}

/// One session over a conveyed service door and a dedicated ring window.
fn session_to(door: u64, pool_cap: u64, as_cap: CapHandle, ring_va: u64) -> Option<ClientSession> {
    ClientSession::connect_conveyed(
        CapHandle(door as usize),
        CapKind::Ref,
        CapHandle(pool_cap as usize),
        as_cap,
        ring_va as usize,
    )
    .ok()
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    nomad::log::log(b"smoke-auth: up");
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        fail_marker(b"smoke: no tranche");
    };
    let Some(as_entry) = tranche.first(nomad::tranche::ROLE_SELF_AS) else {
        fail_marker(b"smoke: no self-AS");
    };
    let as_cap = CapHandle(as_entry.handle as usize);
    let Some(pool_entry) = tranche.first(nomad::tranche::ROLE_POOL) else {
        fail_marker(b"smoke: no pool");
    };
    let pool_cap = pool_entry.handle;
    // The two service grants: srv-auth's door (the `asrv` badge) and
    // drv-serial's door (the `gio` badge).
    let Some(auth_door) = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == authabi::AUTH_SERVICE_BRAND)
        .map(|e| e.handle)
    else {
        fail_marker(b"smoke: no auth grant");
    };
    // The serial lane: a direct `gio` grant (the boot root's own
    // driver), or SRV.Dev's door — CLAIM_CLASS(stream) spawns the
    // serial driver on demand and answers with its service cap.
    let direct_serial = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == gio::GIO_SERVICE_BRAND)
        .map(|e| e.handle);
    let dev_door = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == devabi::DEV_BRAND_SERVICE)
        .map(|e| e.handle);
    if direct_serial.is_none() && dev_door.is_none() {
        fail_marker(b"smoke: no serial grant");
    }
    // The device objects' span (rings and buffers) and the catalog.
    let mut env = device::real::Env::new(pool_cap, as_cap.0 as u64, DEVICE_SPAN_VA, DEVICE_SPAN_LEN);
    let mut catalog = dev_door.and_then(|d| device::real::catalog(&mut env, d).ok());

    // 1. The credential frame: the password drawn into a pool frame.
    let Some(cred_frame) = frame_at(pool_cap, as_cap, CRED_FRAME_VA) else {
        fail_marker(b"smoke: no cred frame");
    };
    // SAFETY: the frame is our own live RW mapping (the length is the
    // password's own budget).
    unsafe {
        let window = core::slice::from_raw_parts_mut(CRED_FRAME_VA as *mut u8, 4096);
        window[..PASSWORD.len()].copy_from_slice(PASSWORD);
    }

    // 2. The LOGON over the session plane to srv-auth's door.
    let Some(mut auth_session) = session_to(auth_door, pool_cap, as_cap, AUTH_RING_VA) else {
        fail_marker(b"smoke: auth session refused");
    };
    let verdict = logon(&mut auth_session, cred_frame);

    // 3. The verdict marker on the console: the catalog's `console`
    //    (the configured name of stream 0 — SRV.Dev spawns the serial
    //    driver on the claim), or the boot root's direct `gio` door.
    let marker = if verdict { MARKER_OK } else { MARKER_FAIL };
    let written = match (catalog.as_mut(), direct_serial) {
        (Some(cat), _) => match device::real::open_stream_name(cat, &mut env, "console") {
            Ok(mut console) => console.write(marker).map(|n| n == marker.len()).unwrap_or(false),
            Err(e) => {
                log_err(b"smoke: console err=", e);
                false
            }
        },
        (None, Some(door)) => write_direct(door, pool_cap, as_cap, marker),
        (None, None) => false,
    };
    if !written {
        nomad::log::log(b"smoke: serial write refused");
        exit(match verdict {
            true => 4,
            false => 5,
        });
    }
    // 4. The platform epilogue (optional roles): the wall clock's
    //    word on the log, then the power-off — the machine ends the
    //    stand itself instead of the harness's timeout.
    platform_epilogue(&tranche, catalog.as_mut(), &mut env, pool_cap, as_cap);
    // The smoke's exit: the verdict's own word (0 = OK, 1 = FAIL —
    // the supervisor's cue, the marker already on the wire).
    exit(match verdict { true => 0, false => 1 });
}

/// The `rtc` role's time on the log, then the `power` role's S5. The
/// catalog's instances first (`rtc0`, `power0`: the platform providers
/// SRV.Dev serves), the direct doors otherwise. A missing role is
/// skipped (the machine may have neither); a refused power-off is
/// logged with its status (the stand then times out).
fn platform_epilogue(
    tranche: &nomad::tranche::Tranche<'_>,
    catalog: Option<&mut device::Catalog<device::real::SessionChannel>>,
    env: &mut device::real::Env,
    pool_cap: u64,
    as_cap: CapHandle,
) {
    use device::catalog::Select;
    if let Some(cat) = catalog {
        match device::real::open_clock(cat, env, Select::Any) {
            Ok(mut clock) => match clock.now() {
                Ok(t) => log_num(b"smoke: rtc0 unix=", t),
                Err(e) => log_err(b"smoke: rtc0 err=", e),
            },
            Err(e) => log_err(b"smoke: no rtc0 err=", e),
        }
        match device::real::open_power(cat, env, Select::Name("power0")) {
            Ok(mut power) => {
                let e = power.off();
                log_err(b"smoke: poweroff err=", e);
            }
            Err(e) => log_err(b"smoke: no power0 err=", e),
        }
        return;
    }
    let door = |brand| {
        tranche
            .all(nomad::tranche::ROLE_SERVICE)
            .find(|e| e.badge == brand)
            .map(|e| e.handle)
    };
    let void = [CapHandle(nomad::wire::VOID_CAP as usize); 4];
    if let Some(mut rtc) = door(platabi::RTC_SERVICE_BRAND)
        .and_then(|d| session_to(d, pool_cap, as_cap, RTC_RING_VA))
    {
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = platabi::RTC_OP_GET;
        msg.r[2] = 0x71;
        let mut reply = void;
        match rtc.call(&mut msg, &void, &mut reply) {
            Ok(0) if msg.r[2] == platabi::PLAT_OK => log_num(b"smoke: rtc unix=", msg.r[3]),
            _ => log_num(b"smoke: rtc err=", msg.r[2]),
        }
    }
    if let Some(mut power) = door(platabi::POWER_SERVICE_BRAND)
        .and_then(|d| session_to(d, pool_cap, as_cap, POWER_RING_VA))
    {
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = platabi::POWER_OP_OFF;
        msg.r[2] = 0x72;
        let mut reply = void;
        // Success never returns; a reply is the refusal.
        let _ = power.call(&mut msg, &void, &mut reply);
        log_num(b"smoke: poweroff err=", msg.r[2]);
    }
}

/// A device error on the log: the status, or 1000 + a transport word.
fn log_err(tag: &[u8], e: device::Error) {
    log_num(
        tag,
        match e {
            device::Error::Status(s) => s,
            device::Error::Transport(t) => 1000 + t,
            device::Error::Protocol => 2000,
            device::Error::NoMemory => 2001,
        },
    );
}

/// `<tag><decimal>` on the log (32-byte line).
fn log_num(tag: &[u8], v: u64) {
    let mut line = [0u8; 32];
    let n = tag.len().min(20);
    line[..n].copy_from_slice(&tag[..n]);
    let mut digits = [0u8; 20];
    let mut d = 0;
    let mut v = v;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let mut at = n;
    while d > 0 && at < line.len() {
        d -= 1;
        line[at] = digits[d];
        at += 1;
    }
    nomad::log::log(&line[..at]);
}

/// One LOGON: the name rides the data slots, the credential frame the
/// cap train; the reply's status is the verdict (`AUTH_OK` = the
/// session minted).
fn logon(session: &mut ClientSession, cred_frame: u64) -> bool {
    let (name0, name1) = match authabi::name_to_words(
        core::str::from_utf8(PRINCIPAL).unwrap_or(""),
    ) {
        Some(words) => words,
        None => return false,
    };
    let mut msg = MsgRegs::ZEROED;
    msg.r[1] = authabi::AUTH_OP_LOGON;
    msg.r[2] = 0x51; // the tag
    msg.r[3] = name0;
    msg.r[4] = name1;
    let caps = [CapHandle(cred_frame as usize), CapHandle(nomad::wire::VOID_CAP as usize), CapHandle(nomad::wire::VOID_CAP as usize), CapHandle(nomad::wire::VOID_CAP as usize)];
    let mut reply_caps = [CapHandle(nomad::wire::VOID_CAP as usize); 4];
    match session.call(&mut msg, &caps, &mut reply_caps) {
        Ok(r0) => {
            // The reply rides r2..r5: [tag, status, session, length];
            // r0 is the transport's own word (0 = the session's
            // reply arrived).
            r0 == 0
                && msg.r[2] == authabi::AUTH_OK
        }
        Err(_) => false,
    }
}

/// The marker through the boot root's direct `gio` door (no catalog):
/// one GIO-stream WRITE from a marker frame.
fn write_direct(door: u64, pool_cap: u64, as_cap: CapHandle, marker: &[u8]) -> bool {
    let Some(mut session) = session_to(door, pool_cap, as_cap, SERIAL_RING_VA) else {
        return false;
    };
    let Some(frame) = frame_at(pool_cap, as_cap, MARKER_FRAME_VA) else {
        return false;
    };
    // SAFETY: our own live RW mapping (the marker's own budget).
    unsafe {
        let window = core::slice::from_raw_parts_mut(MARKER_FRAME_VA as *mut u8, 4096);
        window[..marker.len()].copy_from_slice(marker);
    }
    let len = marker.len() as u64;
    let mut msg = MsgRegs::ZEROED;
    msg.r[1] = gio::GIO_OP_WRITE;
    msg.r[2] = 0x61;
    msg.r[3] = 0;
    msg.r[4] = len;
    let void = CapHandle(nomad::wire::VOID_CAP as usize);
    let caps = [CapHandle(frame as usize), void, void, void];
    let mut reply_caps = [void; 4];
    matches!(session.call(&mut msg, &caps, &mut reply_caps), Ok(0))
        && msg.r[2] == gio::GIO_OK
        && msg.r[3] == len
}

/// The fail marker's own boot path (a wiring lie): the log ring
/// carries the word, the exit follows (there is no serial lane to
/// carry the marker when the birthright lies).
fn fail_marker(msg: &[u8]) -> ! {
    nomad::log::log(msg);
    exit(1)
}
