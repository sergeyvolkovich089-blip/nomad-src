//! crt-demo — the C-shaped application demo (docs/servers.md §15):
//! a binary whose `main` is the C world's own signature, linked
//! against the crt (the `_start`, the arrays, the funnel, the heap).
//! The whole point is the *shape*: SRV.Perm's `LAUNCH` (or any
//! spawner driving the linker library) lifts it, `main` runs, the
//! boot log carries the voice, the exit code rides the `TASK_EXIT`
//! kill path.
//!
//! The nomad port's birthright: the boot tranche (arg0) replaces the
//! old endowment scan — the `fses` service sender is a
//! `ROLE_SERVICE` entry whose badge is the brand word, the pool and
//! the own AS cap are `ROLE_POOL`/`ROLE_SELF_AS`, and the FS
//! dialogue rides a [`nomad::session::ClientSession`] (the ring +
//! doorbell + cap-train hybrid — the gio-device real client's
//! shape).
//!
//! **Runs only on the nomad target** (`--features boot`, target
//! `x86_64-unknown-none`).

#![no_std]
#![no_main]

#[global_allocator]
static ALLOCATOR: libmalloc::global::System = libmalloc::global::System;

use mimoza_libcrt::{crt_exit, ArrayFn};

// The FS probe's wire vocabulary (the FS-smoke's client side,
// INTEGRATION.md step 6): the shapes include/abi/fs pins, the demo encodes.
use fs::{encode_path, Reply, Request, FS_OK, FS_OP_CLOSE, FS_OP_OPEN, FS_OP_READ, VOID_CAP};

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::session::ClientSession;
use nomad::wire::MsgRegs;
use nomad::SysResult;

/// The FS service's connect brand (the config's `"fses"` — the same
/// word permabi's SERVICE_FS row and the tranche's `ROLE_SERVICE`
/// badge carry).
const FS_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"fses") as u64;
/// One page — the READ quantum (a READ transfers at most one page).
const PAGE: usize = 0x1000;
/// The probe's frame window (the gio-device real client's convention:
/// above the link arena, below the TLS window, clear of libcrt's heap
/// at 0x7F00_0000_0000).
const FS_FRAME_WINDOW: u64 = 0x0000_3000_0000_0000;
/// Where the probe's conversation ring maps (one 8 KiB ring, the
/// gio-device client's twin belt).
const SESSION_RING: usize = 0x0000_3F00_0000_0000;

/// Fail-fast (the workspace's discipline: nothing to unwind into).
#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"crt-demo: panic");
    crt_exit(8);
}

/// The demo's own constructor — the `.init_array` walk's witness (a
/// word the main path reads back: the constructor ran first, as the
/// C world demands).
static CTOR_RAN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[used]
#[unsafe(link_section = ".init_array")]
static DEMO_INIT: ArrayFn = demo_ctor;

unsafe extern "C" fn demo_ctor() {
    CTOR_RAN.store(0xC0DE, core::sync::atomic::Ordering::Relaxed);
}

#[unsafe(no_mangle)]
extern "C" fn main(_argc: isize, _argv: *const u8, _envp: *const u8) -> isize {
    // The crt's voice: one log line through the in-process ring (the
    // honest nomad v1 — SYS_LOG is a PORT.md gap).
    nomad::log::log(b"crt-demo: hello from main\n");
    // The constructor's witness.
    if CTOR_RAN.load(core::sync::atomic::Ordering::Relaxed) != 0xC0DE {
        nomad::log::log(b"crt-demo: ctor never ran!\n");
        crt_exit(2);
    }
    // The heap's witness: one malloc, one write, one read-back.
    let block = libmalloc::global::malloc(64);
    if block.is_null() {
        nomad::log::log(b"crt-demo: heap unarmed\n");
        crt_exit(3);
    }
    // SAFETY: malloc's own contract (64 bytes, 16-aligned).
    unsafe {
        core::ptr::write_bytes(block, 0x5A, 64);
        assert_eq!(core::ptr::read(block as *const u64), 0x5A5A_5A5A_5A5A_5A5A);
    }
    libmalloc::global::free(block);
    nomad::log::log(b"crt-demo: heap ok\n");
    // The FS probe (INTEGRATION.md step 6): the tranche's `fses`
    // service entry is the client's authority; a spawn without the
    // grant keeps the plain crt demo (the documented degradation,
    // exit 0).
    match find_service_entry() {
        Some(entry) => fs_probe(entry),
        None => {
            nomad::log::log(b"crt-demo: no fs grant - probe skipped\n");
            0
        }
    }
}

/// The birthright the demo's probe needs, parsed from the boot
/// tranche (the page `arg0` names — the entry word the crt
/// published).
struct Birthright {
    /// The `fses` service sender (a `ROLE_SERVICE` entry, badge =
    /// the brand word).
    fs_service: u64,
    /// The `ROLE_POOL` drawing cap.
    pool: u64,
    /// The `ROLE_SELF_AS` mapping cap.
    as_cap: u64,
}

/// The tranche walk: the `fses` service entry (badge = brand) plus
/// the pool/self-AS pair — one parse, no allocation.
fn find_service_entry() -> Option<Birthright> {
    let arg = mimoza_libcrt::ENTRY_ARG.load(core::sync::atomic::Ordering::Relaxed);
    if arg == 0 {
        return None;
    }
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(arg as *const u8, 4096) };
    let tranche = nomad::tranche::Tranche::parse(page)?;
    let fs_service =
        tranche.all(nomad::tranche::ROLE_SERVICE).find(|e| e.badge == FS_SERVICE_BRAND)?;
    let pool = tranche.first(nomad::tranche::ROLE_POOL)?;
    let as_cap = tranche.first(nomad::tranche::ROLE_SELF_AS)?;
    Some(Birthright {
        fs_service: fs_service.handle,
        pool: pool.handle,
        as_cap: as_cap.handle,
    })
}

/// One page out of the pool, mapped RW at the probe's window (the
/// gio-device real client's pattern — one permanent frame, never
/// unmapped: the pool has no free, the frame dies with the task).
/// Returns the frame cap (the READ message's `caps[0]`).
fn arm_frame(br: &Birthright) -> Option<u64> {
    let frame = match nomad::mem::mem_alloc_kind(
        CapHandle(br.pool as usize),
        CapKind::Ref,
        0, // order 0: one page
    ) {
        SysResult::Ok(h) => h,
        SysResult::Err(_) => return None,
    };
    match nomad::mem::mem_map(
        CapHandle(frame),
        CapKind::Owned,
        CapHandle(br.as_cap as usize),
        CapKind::Ref,
        FS_FRAME_WINDOW as usize,
        Rights::READ.union(Rights::WRITE),
    ) {
        SysResult::Ok(_) => Some(frame as u64),
        SysResult::Err(_) => None,
    }
}

/// One FS dialogue round trip over the connected session (the hybrid
/// transport: the request frame rides the ring, the reply's `r1..r5`
/// come home in the same in-out slot). The window cap never leaves
/// VOID here: the demo volume's copying backing conveys none.
fn fs_call(session: &mut ClientSession, req: Request) -> Option<Reply> {
    let mut data = [0u64; 4];
    let mut caps = [VOID_CAP; 4];
    req.encode(&mut data, &mut caps);
    let mut msg = MsgRegs::ZEROED;
    msg.r[1] = data[0];
    msg.r[2] = data[1];
    msg.r[3] = data[2];
    msg.r[4] = data[3];
    // The request plane conveys no caps (the ride frame's own handle
    // is a caller's choice — this helper's callers spell the frames
    // themselves when they ride one).
    let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
    let _ = caps; // the request plane conveys no caps (the frame-less
                  // ops — OPEN/CLOSE — carry none on the wire)
    match session.call(&mut msg, &[CapHandle(VOID_CAP as usize); 4], &mut reply_caps) {
        Ok(_r0) => Some(Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
            &[VOID_CAP; 4],
        )),
        Err(_) => None,
    }
}

/// A log line: fixed text + one decimal number (the in-process log
/// ring's 32-byte line budget).
fn log_line(text: &[u8], v: u64) {
    let mut buf = [0u8; 32];
    let mut len = 0;
    for &b in text {
        if len >= buf.len() {
            break;
        }
        buf[len] = b;
        len += 1;
    }
    let mut digits = [0u8; 20];
    let mut dlen = 0;
    let mut rest = v;
    loop {
        digits[dlen] = b'0' + (rest % 10) as u8;
        dlen += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    while dlen > 0 && len < buf.len() {
        dlen -= 1;
        buf[len] = digits[dlen];
        len += 1;
    }
    nomad::log::log(&buf[..len]);
}

/// A log line: fixed text + 16 bytes hex (the READ plane's witness).
fn log_hex(text: &[u8], bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 32];
    let mut len = 0;
    for &b in text {
        if len >= buf.len() {
            break;
        }
        buf[len] = b;
        len += 1;
    }
    for &b in bytes.iter().take(16) {
        if len + 2 > buf.len() {
            break;
        }
        buf[len] = HEX[(b >> 4) as usize];
        buf[len + 1] = HEX[(b & 0xF) as usize];
        len += 2;
    }
    nomad::log::log(&buf[..len]);
}

/// The FS probe (INTEGRATION.md step 6): OPEN the demo volume's
/// pattern.bin, READ its first page and its tail, CLOSE. Every step's
/// verdict rides the boot log; a failure exits nonzero (the
/// supervisor's cue — the smoke reads the exit and the log).
fn fs_probe(br: Birthright) -> isize {
    let Some(frame_cap) = arm_frame(&br) else {
        nomad::log::log(b"fs probe: frame unarmed\n");
        return 4;
    };

    // The session: connect over the `fses` sender (a conveyed ref),
    // the ring mapped at the session belt.
    let mut session = match ClientSession::connect_conveyed(
        CapHandle(br.fs_service as usize),
        CapKind::Ref,
        CapHandle(br.pool as usize),
        CapHandle(br.as_cap as usize),
        SESSION_RING,
    ) {
        Ok(s) => s,
        Err(_) => {
            nomad::log::log(b"fs probe: session refused\n");
            return 2;
        }
    };

    // OPEN "/v/pattern.bin" — the demo volume's own file (mkfs-embedded,
    // 600 000 B per README-HLFS.txt): the volume binds at /v (the wire's
    // 15-byte inline path limit rules out the doc's /vol for this
    // target), the full path rides the two inline slots.
    let path = match encode_path("/v/pattern.bin") {
        Some(p) => p,
        None => return 5,
    };
    let reply = match fs_call(
        &mut session,
        Request {
            opcode: FS_OP_OPEN,
            tag: 1,
            handle: 0,
            offset: 0,
            path,
            frame_cap: VOID_CAP,
        },
    ) {
        Some(r) => r,
        None => {
            nomad::log::log(b"fs probe: open no reply\n");
            return 6;
        }
    };
    if reply.status != FS_OK {
        log_line(b"fs probe: open failed, status ", reply.status);
        return 7;
    }
    let (handle, size) = (reply.result0, reply.result1);
    log_line(b"fs probe: open ok, handle ", handle);
    log_line(b"fs probe: size ", size);

    // The frame's bytes (mapped in `arm_frame`, never unmapped).
    // SAFETY: the window is mapped RW for the task's life and the
    // slice stays within the one page it covers.
    let frame = unsafe { core::slice::from_raw_parts(FS_FRAME_WINDOW as *const u8, PAGE) };

    // READ #1: the first page (offset 0). The ride frame conveys by
    // the cap train (the server's own handle table records it — the
    // old CALL's cap-convey semantics, now the train's).
    let mut msg = MsgRegs::ZEROED;
    msg.r[1] = FS_OP_READ as u64;
    msg.r[2] = 2; // tag
    msg.r[3] = handle;
    msg.r[4] = 0; // offset
    let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
    match session.call(
        &mut msg,
        &[CapHandle(frame_cap as usize), CapHandle(VOID_CAP as usize), CapHandle(VOID_CAP as usize), CapHandle(VOID_CAP as usize)],
        &mut reply_caps,
    ) {
        Ok(_) => {}
        Err(_) => return 8,
    }
    let reply = Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[VOID_CAP; 4]);
    if reply.status != FS_OK {
        log_line(b"fs probe: read@0 failed, status ", reply.status);
        return 9;
    }
    log_line(b"fs probe: read@0 got ", reply.result0);
    log_hex(b"fs probe: first bytes ", frame);

    // READ #2: the tail (the last partial page — the offset walk's
    // honest bound: the file's own size from OPEN).
    let tail_off = size / PAGE as u64 * PAGE as u64;
    if tail_off < size {
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = FS_OP_READ as u64;
        msg.r[2] = 3; // tag
        msg.r[3] = handle;
        msg.r[4] = tail_off;
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        match session.call(
        &mut msg,
        &[CapHandle(frame_cap as usize), CapHandle(VOID_CAP as usize), CapHandle(VOID_CAP as usize), CapHandle(VOID_CAP as usize)],
        &mut reply_caps,
    ) {
            Ok(_) => {}
            Err(_) => return 10,
        }
        let reply = Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[VOID_CAP; 4]);
        if reply.status != FS_OK {
            log_line(b"fs probe: read@tail failed, status ", reply.status);
            return 11;
        }
        let expect = size - tail_off;
        if reply.result0 != expect {
            log_line(b"fs probe: tail short, got ", reply.result0);
            return 12;
        }
        log_line(b"fs probe: read@tail got ", reply.result0);
    }

    // CLOSE: the session handle retires (the server's bookkeeping —
    // the open-reference layer's pin released).
    let reply = match fs_call(
        &mut session,
        Request {
            opcode: FS_OP_CLOSE,
            tag: 4,
            handle,
            offset: 0,
            path: [0; 2],
            frame_cap: VOID_CAP,
        },
    ) {
        Some(r) => r,
        None => return 13,
    };
    if reply.status != FS_OK {
        log_line(b"fs probe: close failed, status ", reply.status);
        return 14;
    }
    nomad::log::log(b"fs probe: ok, exiting 0\n");
    0
}
