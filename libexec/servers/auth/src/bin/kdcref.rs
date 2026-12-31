//! kdcref — the reference Kerberos KDC's thin boot binary (BRIEF-5
//! §4, AUTH-REMOTE-DESIGN §3): the host module `srv_auth::kdcref` is
//! the whole server; this file only wires the birthright tranche to
//! it — the same discipline the authrem bin rides.
//!
//! ## The boot wiring
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the pool's maps) |
//! | `ROLE_DOORBELL` | the session-plane service door (drained each round; a session CALL answers the honest refusal — the Kerberos protocol is datagram-shaped) |
//! | `ROLE_SERVICE` | the `NET_SERVICE_BRAND` connect grant — the NSOCK lane to srv-net |
//! | `ROLE_POOL` | the frame pool — the datagram slots |
//! | `ROLE_CONFIG` | the Kerberos triple (`auth.realm`, `auth.hostkey`) and the users' facts (`auth.user.*` — the credential word is the BETA plaintext password) |
//!
//! The service itself: `LISTEN 88` on the net plane → `RECV` the
//! request datagram → `KdcrefServer::handle` → `SEND_TO` the origin
//! the RECV reply carried. The clock is `TIME_NOW`; the key mill's
//! seed is the smoke's own constant word.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

// The server's heap — srv-auth's own discipline (the kdcref module's
// small Vecs ride it).
const HEAP_SIZE: usize = 64 * 1024;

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

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: core::alloc::Layout) {
        // Bump: wholesale reclamation at process death.
    }
}

#[global_allocator]
static HEAP: Bump = Bump {
    offset: core::sync::atomic::AtomicUsize::new(0),
    arena: core::cell::UnsafeCell::new([0u8; HEAP_SIZE]),
};

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::SysResult;
use nomad::server::{Handler, Reply as ServerReply, ServerLoop};
use srv_auth::crypto::KEY_LEN;
use srv_auth::kdcref::KdcrefServer;
use srv_auth::netpool::{FramePlane, NetPool, NsCall, NsClient};
use srv_auth::vars::{auth_vars, CONFIG_WINDOW};

/// The Kerberos KDC's port (the lane's own word).
const PORT: u64 = 88;
/// The key mill's seed — the smoke's own constant (a deployment's
/// seed is the protected-store round's word; the honest v1).
const SEED: [u8; 32] = [0x5Au8; 32];

fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize);
}

fn boot_fail(code: u64, msg: &[u8]) -> ! {
    nomad::log::log(msg);
    exit(code)
}

#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"kdcref: panic");
    exit(8)
}

/// The clock word (ms since boot — the preauth window's own clock).
fn now_ms() -> u64 {
    // TIME_NOW is the kernel's TSC scale (ticks), not ns — TIME_FREQ
    // converts (polygon 2026-12-06: the old `/ 1_000_000` read a 2 GHz
    // TSC as ns, so every deadline ran at half speed).
    match (nomad::time::time_now(), nomad::time::time_freq()) {
        (SysResult::Ok(ticks), SysResult::Ok(freq)) if freq != 0 => {
            (ticks as u128 * 1000 / freq as u128) as u64
        }
        _ => 0,
    }
}

/// The session-plane refusal: the Kerberos protocol is
/// datagram-shaped — a session CALL to this door is not a word this
/// server serves.
struct DatagramOnly;

impl Handler for DatagramOnly {
    fn request(&mut self, _badge: u64, _data: [u64; 4], _caps: [u64; 4]) -> ServerReply {
        ServerReply::Sync {
            r0: 1,
            data: [0, 1, 0, 0],
            caps: [nomad::wire::VOID_CAP; 4],
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    nomad::log::log(b"kdcref: up (nomad tranche)");
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START (srv-auth's own contract).
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        boot_fail(1, b"kdcref: tranche incomplete");
    };
    let Some(as_entry) = tranche.first(nomad::tranche::ROLE_SELF_AS) else {
        boot_fail(1, b"kdcref: no self-AS in tranche");
    };
    let as_cap = CapHandle(as_entry.handle as usize);
    let Some(door_entry) = tranche.first(nomad::tranche::ROLE_DOORBELL) else {
        boot_fail(1, b"kdcref: no doorbell in tranche");
    };
    let Some(pool_entry) = tranche.first(nomad::tranche::ROLE_POOL) else {
        boot_fail(1, b"kdcref: no pool in tranche");
    };
    let pool_cap = pool_entry.handle;
    let Some(service) = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == netsockabi::NET_SERVICE_BRAND)
    else {
        boot_fail(1, b"kdcref: no net service grant");
    };

    // The Kerberos triple + the users' facts out of the config
    // window: `auth.realm`, `auth.hostkey` (64 hex = 32 bytes), and
    // the users' records (the credential word is the password).
    let facts = match srv_auth::vars::remote_from_config(&tranche, as_cap) {
        Ok(facts) => facts,
        Err(_) => boot_fail(1, b"kdcref: bad remote facts"),
    };
    if facts.kdc_ip == 0 && facts.source != authabi::Source::Local {
        boot_fail(1, b"kdcref: no kdc address word");
    }
    let mut hostkey = [0u8; KEY_LEN];
    hostkey.copy_from_slice(&facts.hostkey);
    let realm = facts.realm_str();

    let mut server = KdcrefServer::new(SEED, realm.as_bytes(), &hostkey);
    let mut filled = false;
    if let Some(config) = tranche.first(nomad::tranche::ROLE_CONFIG) {
        let pages = config.aux.max(1);
        if let SysResult::Err(_) = nomad::mem::mem_map(
            CapHandle(config.handle as usize),
            CapKind::Ref,
            as_cap,
            CapKind::Ref,
            CONFIG_WINDOW as usize,
            Rights::READ,
        ) {
            boot_fail(3, b"kdcref: config map refused");
        }
        // SAFETY: the window covers exactly the granted frames (the
        // loader's table — the saturating size keeps a lying `aux`
        // word from driving the length).
        let bytes: &[u8] = unsafe {
            core::slice::from_raw_parts(
                CONFIG_WINDOW as *const u8,
                pages.saturating_mul(4096) as usize,
            )
        };
        if let Ok(window) = boot_protocol::vars::VarWindow::open(bytes) {
            if let Ok(users) = auth_vars(&window) {
                for spec in users.specs().iter().flatten() {
                    let password = spec.cred.unwrap_or("");
                    let _ = server.add(
                        spec.name.as_bytes(),
                        password.as_bytes(),
                        spec.uid,
                        spec.gid,
                        spec.rights,
                    );
                }
                filled = true;
            }
        }
        let _ = nomad::mem::mem_unmap_kind(
            as_cap,
            CapKind::Ref,
            CONFIG_WINDOW as usize,
            pages.saturating_mul(4096) as usize,
        );
    }
    if !filled {
        // The documented default: the BETA owner record (the same
        // word every empty-window world seeds — no surprise).
        let _ = server.add(
            authabi::DEFAULT_USER_NAME.as_bytes(),
            b"",
            authabi::DEFAULT_USER_UID,
            authabi::DEFAULT_USER_GID,
            authabi::AUTH_RIGHTS_ALL as u32,
        );
        nomad::log::log(b"kdcref: default principal (facts round)");
    }

    // The NSOCK lane: the session to srv-net, the frame pool, the
    // listen handle on the KDC's port.
    let calls = match NsClient::new(
        CapHandle(service.handle as usize),
        CapHandle(pool_cap as usize),
        as_cap,
    ) {
        Ok(calls) => calls,
        Err(_) => boot_fail(3, b"kdcref: net session refused"),
    };
    let mut calls = calls;
    let frames = match NetPool::new(pool_cap, as_cap.0 as u64) {
        Ok(frames) => frames,
        Err(_) => boot_fail(3, b"kdcref: net pool refused"),
    };
    let mut frames = frames;
    let listen = netsockabi::Request::listen(1, PORT);
    let handle = match calls.call(&listen, u64::MAX) {
        Ok(reply) if reply.status == netsockabi::NS_OK && reply.r0 != 0 => reply.r0,
        _ => boot_fail(3, b"kdcref: listen refused"),
    };

    // The session-plane door (drained each round).
    let mut loop_door = match ServerLoop::bind_conveyed(CapHandle(door_entry.handle as usize), as_cap) {
        Ok(l) => l,
        Err(_) => boot_fail(3, b"kdcref: server loop refused"),
    };
    let mut door_handler = DatagramOnly;

    // The service loop: drain the door, poll the listen lane, answer
    // every datagram (RECV → handle → SEND_TO), yield between rounds.
    let mut tag = 2u64;
    loop {
        let _ = loop_door.poll_once(&mut door_handler);
        let poll = netsockabi::Request::poll(tag, handle);
        tag = tag.wrapping_add(1);
        let ready = match calls.call(&poll, u64::MAX) {
            Ok(reply) if reply.status == netsockabi::NS_OK => reply.r0 != 0,
            _ => boot_fail(4, b"kdcref: lane died"),
        };
        if !ready {
            nomad::task::task_yield();
            continue;
        }
        let Some(slot) = frames.take() else {
            nomad::task::task_yield();
            continue;
        };
        let cap = frames.cap(slot);
        let recv = netsockabi::Request::recv(tag, handle, netsockabi::MAX_DGRAM);
        tag = tag.wrapping_add(1);
        match calls.call(&recv, cap) {
            Ok(reply) if reply.status == netsockabi::NS_OK && reply.r0 != 0 => {
                let len = reply.r0 as usize;
                let origin = reply.r1;
                let mut buf = [0u8; netsockabi::MAX_DGRAM as usize];
                if frames.read(slot, len, &mut buf[..len]).is_ok() {
                    let answer = server.handle(&buf[..len], now_ms());
                    let n = answer.len();
                    if frames.write(slot, &answer).is_ok() {
                        let send = netsockabi::Request::send_to(tag, handle, n as u64, origin);
                        tag = tag.wrapping_add(1);
                        let _ = calls.call(&send, cap);
                    }
                }
            }
            _ => {
                // An empty lane word mid-round: the next poll's own
                // discipline (never a death).
            }
        }
        frames.put(slot);
    }
}
