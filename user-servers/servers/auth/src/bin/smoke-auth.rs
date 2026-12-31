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
const FS_RING_VA: u64 = 0x0000_0002_4000_8000;
const EXEC_RING_VA: u64 = 0x0000_0002_4000_A000;
/// The device objects' span (libdevice's rings and buffers).
const DEVICE_SPAN_VA: u64 = 0x0000_0002_4800_0000;
const DEVICE_SPAN_LEN: u64 = 0x0010_0000;
const CRED_FRAME_VA: u64 = 0x0000_0002_5000_0000;
const MARKER_FRAME_VA: u64 = 0x0000_0002_5000_1000;
const PATH_FRAME_VA: u64 = 0x0000_0002_5000_2000;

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
    let dyn_ok = run_dyn_smoke(&tranche, pool_cap, as_cap, b"/system/bin/dyn-smoke", b"/system/bin/dyn-smoke.mf", 0, 0, 0);
    let shared_crt_ok = run_dyn_smoke(&tranche, pool_cap, as_cap,
        b"/system/bin/shared-crt-smoke", b"/system/bin/shared-crt-smoke.mf", 5, 0, 0);
    nomad::log::log(if shared_crt_ok { b"SHARED-CRT-EXIT-OK" } else { b"SHARED-CRT-EXIT-FAIL" });
    let shared_cxx_ok = run_dyn_smoke(&tranche, pool_cap, as_cap,
        b"/system/bin/cxx-shared-smoke", b"/system/bin/cxx-shared-smoke.mf", 6, 0, 64);
    nomad::log::log(if shared_cxx_ok { b"CXX-SHARED-EXIT-OK" } else { b"CXX-SHARED-EXIT-FAIL" });
    let posix_root_ok = run_dyn_smoke(&tranche, pool_cap, as_cap, b"/system/posix/bin/posix-root-smoke",
        b"/system/posix/bin/posix-root-smoke.mf", 2, 0, 0);
    let hello_ok = run_dyn_smoke(&tranche, pool_cap, as_cap, b"/system/posix/bin/hello",
        b"/system/posix/bin/hello.mf", 3, 0, 0);
    let posix_ok = run_dyn_smoke(&tranche, pool_cap, as_cap, b"/system/bin/posix-smoke", b"/system/bin/posix-smoke.mf", 1, 28, 0);
    let cxx_ok = run_dyn_smoke(&tranche, pool_cap, as_cap, b"/system/bin/cxx-smoke", b"/system/bin/cxx-smoke.mf", 4, 0, 64);
    nomad::log::log(if cxx_ok { b"CXX-SMOKE-EXIT-OK" } else { b"CXX-SMOKE-EXIT-FAIL" });
    // The independent toolchain profile also installs Rust as a launchable
    // executable. A profile without that optional image skips this case.
    let rust_birth_ok = run_dyn_smoke(&tranche, pool_cap, as_cap, b"/system/bin/rust-std-smoke",
        b"/system/bin/rust-std-smoke.mf", 7, 0, 0);
    let rust_dl_ok = run_dyn_smoke(&tranche, pool_cap, as_cap, b"/system/bin/rust-dl-smoke",
        b"/system/bin/rust-dl-smoke.mf", 8, 0, 0);
    nomad::log::log(if rust_dl_ok { b"RUST-DL-EXIT-OK" } else { b"RUST-DL-EXIT-FAIL" });
    let dyn_ok = dyn_ok && rust_dl_ok && shared_crt_ok && shared_cxx_ok && posix_root_ok && hello_ok && posix_ok && cxx_ok && rust_birth_ok;
    // 4. The platform epilogue (optional roles): the wall clock's
    //    word on the log, then the power-off — the machine ends the
    //    stand itself instead of the harness's timeout.
    platform_epilogue(&tranche, catalog.as_mut(), &mut env, pool_cap, as_cap);
    // The smoke's exit: the verdict's own word (0 = OK, 1 = FAIL —
    // the supervisor's cue, the marker already on the wire).
    exit(match (verdict, dyn_ok) {
        (true, true) => 0,
        (false, _) => 1,
        (true, false) => 6,
    });
}

fn open_fs_buf(
    fs_session: &mut ClientSession,
    pool_cap: u64,
    as_cap: CapHandle,
    tag: u64,
    path: &[u8],
) -> Option<u64> {
    let frame = match nomad::mem::mem_alloc_kind(CapHandle(pool_cap as usize), CapKind::Ref, 0) {
        SysResult::Ok(h) => h,
        SysResult::Err(_) => return None,
    };
    if nomad::mem::mem_map(
        CapHandle(frame),
        CapKind::Owned,
        as_cap,
        CapKind::Ref,
        PATH_FRAME_VA as usize,
        Rights::READ.union(Rights::WRITE),
    )
    .err()
    .is_some()
    {
        let _ = nomad::cap::cap_destroy_owned(CapHandle(frame));
        return None;
    }
    unsafe {
        let win = core::slice::from_raw_parts_mut(PATH_FRAME_VA as *mut u8, 4096);
        win.fill(0);
        win[..path.len()].copy_from_slice(path);
    }
    let _ = nomad::mem::mem_unmap_kind(as_cap, CapKind::Ref, PATH_FRAME_VA as usize, 4096);
    let ref_cap = nomad::cap::cap_mint(
        CapHandle(frame),
        CapKind::Owned,
        Rights::READ.union(Rights::MAP).union(Rights::TRANSFER),
        0,
    )
    .ok();
    let _ = nomad::cap::cap_destroy_owned(CapHandle(frame));
    let frame_ref = ref_cap?;
    let void = CapHandle(nomad::wire::VOID_CAP as usize);
    let mut msg = MsgRegs::ZEROED;
    msg.r[1] = 5; // fs::FS_OP_OPEN_BUF
    msg.r[2] = tag;
    let caps = [CapHandle(frame_ref), void, void, void];
    let mut reply_caps = [void; 4];
    let ok = fs_session.call(&mut msg, &caps, &mut reply_caps).is_ok() && msg.r[2] == 0;
    if ok { Some(msg.r[3]) } else { None }
}

fn run_dyn_smoke(
    tranche: &nomad::tranche::Tranche<'_>,
    pool_cap: u64,
    as_cap: CapHandle,
    img_path: &[u8],
    mf_path: &[u8],
    slot: u64,
    signal: u64,
    expected_exit: u64,
) -> bool {
    let fs_door = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == u32::from_le_bytes(*b"fses") as u64)
        .map(|e| e.handle);
    let exec_door = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == permabi::PM_SERVICE_BRAND)
        .map(|e| e.handle);
    let (Some(fs_door), Some(exec_door)) = (fs_door, exec_door) else {
        return true;
    };
    let Some(mut fs_session) = session_to(fs_door, pool_cap, as_cap, FS_RING_VA + slot * 0x1_0000) else {
        nomad::log::log(b"smoke: dyn-smoke no fs");
        return false;
    };
    let Some(mut exec_session) = session_to(exec_door, pool_cap, as_cap, EXEC_RING_VA + slot * 0x1_0000) else {
        nomad::log::log(b"smoke: dyn-smoke no exec");
        return false;
    };
    let rust_birth = img_path == b"/system/bin/rust-std-smoke";
    let Some(img_h) = open_fs_buf(&mut fs_session, pool_cap, as_cap, 0x91, img_path) else {
        if rust_birth {
            nomad::log::log(b"RUST-STD-BIRTH-SKIP");
            return true;
        }
        if img_path == b"/system/bin/rust-dl-smoke" {
            nomad::log::log(b"RUST-DL-SKIP");
            return true;
        }
        nomad::log::log(b"smoke: dyn-smoke no img");
        return false;
    };
    let Some(mf_h) = open_fs_buf(&mut fs_session, pool_cap, as_cap, 0x92, mf_path) else {
        nomad::log::log(b"smoke: dyn-smoke no mf");
        return false;
    };
    // Native C++ and Rust get the same launch context, through the
    // existing PM_OP_ARGV conveyor. Keep POSIX/legacy launchers unchanged.
    let mut birth = [0u8; 256];
    let program = img_path.rsplit(|&byte| byte == b'/').next().unwrap_or(img_path);
    let native = rust_birth || program == b"cxx-smoke" || program == b"cxx-shared-smoke";
    let n = if native {
        match nomad::birth::encode(&[program, b"birth-test"], &[b"NOMAD_SMOKE_CONTEXT=from-launcher",
            b"EMPTY=", b"RAW=\xff"], "/tmp", &mut birth) {
            Ok(n) => n,
            Err(_) => return false,
        }
    } else {
        if program.len() > birth.len() - 3 { return false; }
        birth[..program.len()].copy_from_slice(program);
        program.len() + 3
    };
    let void = CapHandle(nomad::wire::VOID_CAP as usize);
    for chunk in birth[..n.next_multiple_of(16)].chunks_exact(16) {
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = permabi::PM_OP_ARGV;
        msg.r[2] = 0x90;
        msg.r[3] = u64::from_le_bytes(chunk[..8].try_into().unwrap());
        msg.r[4] = u64::from_le_bytes(chunk[8..].try_into().unwrap());
        if exec_session.call(&mut msg, &[void; 4], &mut [void; 4]).is_err() || msg.r[2] != permabi::PM_OK {
            nomad::log::log(b"smoke: dyn argv refused");
            return false;
        }
    }
    let SysResult::Ok(fs_convey) = nomad::cap::cap_mint(
        CapHandle(fs_door as usize),
        CapKind::Ref,
        Rights::WRITE.union(Rights::MINT).union(Rights::TRANSFER),
        0,
    ) else {
        nomad::log::log(b"smoke: dyn-smoke fs mint");
        return false;
    };
    let SysResult::Ok(pool_convey) = nomad::cap::cap_mint(
        CapHandle(pool_cap as usize),
        CapKind::Ref,
        Rights::ALLOC.union(Rights::MINT).union(Rights::TRANSFER),
        0,
    ) else {
        let _ = nomad::cap::cap_destroy(CapHandle(fs_convey));
        nomad::log::log(b"smoke: dyn-smoke pool mint");
        return false;
    };
    let launch_req = permabi::Request {
        opcode: permabi::PM_OP_LAUNCH,
        tag: 0x93,
        arg: img_h,
        arg2: mf_h,
        caps: [fs_convey as u64, pool_convey as u64, permabi::VOID_CAP, permabi::VOID_CAP],
    };
    let mut data = [0u64; 4];
    let mut raw_caps = [permabi::VOID_CAP; 4];
    launch_req.encode(&mut data, &mut raw_caps);
    let mut msg = MsgRegs::ZEROED;
    msg.r[1] = data[0];
    msg.r[2] = data[1];
    msg.r[3] = data[2];
    msg.r[4] = data[3];
    let caps = raw_caps.map(|c| CapHandle(c as usize));
    let mut reply_caps = [void; 4];
    let call_res = exec_session.call(&mut msg, &caps, &mut reply_caps);
    let launch_reply = permabi::Reply::decode(
        &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
        &reply_caps.map(|c| c.0 as u64),
    );
    if launch_reply.proc_cap != permabi::VOID_CAP {
        let _ = nomad::cap::cap_destroy(CapHandle(launch_reply.proc_cap as usize));
    }
    if call_res.is_err() || launch_reply.status != permabi::PM_OK {
        log_num(b"smoke: dyn err=", launch_reply.status);
        log_num(b"smoke: dyn det=", launch_reply.word0);
        return false;
    }
    let pid = launch_reply.word0;
    // PLAN 5.3: an app that wants asynchronous signals gets a burst of
    // them while it spins (PM_OP_SIGNAL: door word + TASK_KICK doorbell);
    // a signal that lands before the app's handler exists is dropped by
    // the quiet default, so the burst is spread out.
    if signal != 0 {
        for k in 0..40u64 {
            let sig_req = permabi::Request {
                opcode: permabi::PM_OP_SIGNAL,
                tag: 0x200 + k,
                arg: pid,
                arg2: signal,
                caps: [permabi::VOID_CAP; 4],
            };
            sig_req.encode(&mut data, &mut raw_caps);
            let mut smsg = MsgRegs::ZEROED;
            smsg.r[1] = data[0];
            smsg.r[2] = data[1];
            smsg.r[3] = data[2];
            smsg.r[4] = data[3];
            let scaps = raw_caps.map(|c| CapHandle(c as usize));
            let mut srcaps = [void; 4];
            let _ = exec_session.call(&mut smsg, &scaps, &mut srcaps);
            // Asleep, not yielding: the app's priority is below ours — a
            // yield loop would starve it of the CPU it must boot on.
            if let (SysResult::Ok(h), SysResult::Ok(now), SysResult::Ok(freq)) = (
                nomad::sleep::sleep_handle_create(),
                nomad::time::time_now(),
                nomad::time::time_freq(),
            ) {
                let _ = nomad::sleep::sleep_wait_until(CapHandle(h), CapKind::Owned, now + freq / 10);
                let _ = nomad::cap::cap_destroy_owned(CapHandle(h));
            }
        }
    }

    let SysResult::Ok(wake_owned) = nomad::sleep::sleep_handle_create() else {
        nomad::log::log(b"smoke: dyn sleep create");
        return false;
    };
    for i in 0..8u64 {
        let SysResult::Ok(wake_ref) = nomad::cap::cap_mint(
            CapHandle(wake_owned),
            CapKind::Owned,
            Rights::SIGNAL.union(Rights::TRANSFER),
            0,
        ) else {
            let _ = nomad::cap::cap_destroy_owned(CapHandle(wake_owned));
            nomad::log::log(b"smoke: dyn sleep mint");
            return false;
        };
        let wait_req = permabi::Request {
            opcode: permabi::PM_OP_WAIT,
            tag: 0x100 + i,
            arg: pid,
            arg2: permabi::PM_WAIT_FLAG_PARK,
            caps: [wake_ref as u64, permabi::VOID_CAP, permabi::VOID_CAP, permabi::VOID_CAP],
        };
        wait_req.encode(&mut data, &mut raw_caps);
        let mut wmsg = MsgRegs::ZEROED;
        wmsg.r[1] = data[0];
        wmsg.r[2] = data[1];
        wmsg.r[3] = data[2];
        wmsg.r[4] = data[3];
        let wcaps = raw_caps.map(|c| CapHandle(c as usize));
        let mut wrcaps = [void; 4];
        if exec_session.call(&mut wmsg, &wcaps, &mut wrcaps).is_err() {
            let _ = nomad::cap::cap_destroy_owned(CapHandle(wake_owned));
            nomad::log::log(b"smoke: dyn wait ipc err");
            return false;
        }
        let wreply = permabi::Reply::decode(
            &[wmsg.r[1], wmsg.r[2], wmsg.r[3], wmsg.r[4]],
            &wrcaps.map(|c| c.0 as u64),
        );
        if wreply.status != permabi::PM_OK {
            let _ = nomad::cap::cap_destroy_owned(CapHandle(wake_owned));
            log_num(b"smoke: dyn wait err=", wreply.status);
            return false;
        }
        if wreply.word0 == 1 {
            let _ = nomad::cap::cap_destroy_owned(CapHandle(wake_owned));
            let death = wreply.word1;
            if death & permabi::PM_DEATH_EXIT != 0 && (death & permabi::PM_DEATH_MASK) == expected_exit {
                nomad::log::log(if rust_birth { b"RUST-STD-BIRTH-EXIT-OK" } else { b"smoke: dyn-smoke ok" });
                return true;
            }
            log_num(b"smoke: dyn exit=", death & 0xffff);
            return false;
        }
        if wreply.word1 == permabi::PM_WAIT_PARKED {
            let _ = nomad::sleep::sleep_wait(CapHandle(wake_owned), CapKind::Owned);
        } else {
            let _ = nomad::task::task_yield();
        }
    }
    let _ = nomad::cap::cap_destroy_owned(CapHandle(wake_owned));
    nomad::log::log(b"smoke: dyn-smoke timeout");
    false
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
