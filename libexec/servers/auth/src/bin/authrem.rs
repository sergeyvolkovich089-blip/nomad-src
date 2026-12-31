//! authrem — the reference AUTHR server's thin boot binary (BRIEF-5
//! §4, AUTH-REMOTE-DESIGN §2): the host module `srv_auth::authrem` is
//! the whole server; this file only wires the birthright tranche to
//! it. The discipline is srv-auth's own (`main.rs`): the bump heap,
//! the log ring's voice, the exit vocabulary.
//!
//! ## The boot wiring
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the pool's maps) |
//! | `ROLE_DOORBELL` | the session-plane service door (drained each round — the datagram wing is the real service, the door answers `E_REFUSED` to any session CALL: the AUTHR protocol is datagram-shaped, never session-shaped) |
//! | `ROLE_SERVICE` | the `NET_SERVICE_BRAND` connect grant — the NSOCK lane to srv-net |
//! | `ROLE_POOL` | the frame pool — the datagram slots |
//! | `ROLE_CONFIG` | the users' facts (`auth.user.*` — the credential word is the BETA plaintext password) |
//!
//! The service itself: `LISTEN 8899` on the net plane → `RECV` the
//! request datagram → `AuthremServer::handle` → `SEND_TO` the origin
//! the RECV reply carried. The clock is `TIME_NOW`; the seed is the
//! smoke's own constant word (a real deployment's protected-store
//! round — the design doc's own honest limit).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

// The server's heap — srv-auth's own discipline (the authrem module's
// small Vecs ride it; the users' table never allocates per request).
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
use srv_auth::authrem::AuthremServer;
use srv_auth::netpool::{FramePlane, NetPool, NsCall, NsClient};
use srv_auth::vars::{auth_vars, CONFIG_WINDOW};

/// The AUTHR protocol's own port (the wire's word).
const PORT: u64 = 8899;
/// The nonce mill's seed — the smoke's own constant (a deployment's
/// seed is the protected-store round's word; the honest v1).
const SEED: [u8; 32] = [0xA5u8; 32];

fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize);
}

fn boot_fail(code: u64, msg: &[u8]) -> ! {
    nomad::log::log(msg);
    exit(code)
}

#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"authrem: panic");
    exit(8)
}

/// One log line `<tag> <code hex>` — the ring's 32-byte line, no
/// heap (the loop's refusal words: the code is the diagnosis).
fn log_code(tag: &[u8], code: u64) {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut line = [b' '; 32];
    let n = tag.len().min(15);
    line[..n].copy_from_slice(&tag[..n]);
    for i in 0..16 {
        line[n + 1 + i] = H[((code >> ((15 - i) * 4)) & 0xF) as usize];
    }
    nomad::log::log(&line[..n + 17]);
}

/// Consecutive POLL refusals before the lane is declared dead: one
/// refusal is a hiccup (the round yields and retries), a run of them
/// is a dead stack — the supervisor's restart is then the honest call.
const POLL_FAILS_MAX: u32 = 64;

/// The clock word (ms since boot — the server's window check).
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

/// The session-plane refusal: the AUTHR protocol is datagram-shaped —
/// a session CALL to this door is not a word this server serves (the
/// honest refusal, never a drop).
struct DatagramOnly;

impl Handler for DatagramOnly {
    fn request(&mut self, _badge: u64, _data: [u64; 4], _caps: [u64; 4]) -> ServerReply {
        // The one honest word: a refused invocation (r0 = the
        // transport's refusal word).
        ServerReply::Sync {
            r0: 1,
            data: [0, 1, 0, 0],
            caps: [nomad::wire::VOID_CAP; 4],
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    nomad::log::log(b"authrem: up (nomad tranche)");
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START (srv-auth's own contract).
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        boot_fail(1, b"authrem: tranche incomplete");
    };
    let Some(as_entry) = tranche.first(nomad::tranche::ROLE_SELF_AS) else {
        boot_fail(1, b"authrem: no self-AS in tranche");
    };
    let as_cap = CapHandle(as_entry.handle as usize);
    let Some(door_entry) = tranche.first(nomad::tranche::ROLE_DOORBELL) else {
        boot_fail(1, b"authrem: no doorbell in tranche");
    };
    let Some(pool_entry) = tranche.first(nomad::tranche::ROLE_POOL) else {
        boot_fail(1, b"authrem: no pool in tranche");
    };
    let pool_cap = pool_entry.handle;
    // The net plane's connect grant (the NET_SERVICE_BRAND badge).
    let Some(service) = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == netsockabi::NET_SERVICE_BRAND)
    else {
        boot_fail(1, b"authrem: no net service grant");
    };

    // The users' facts out of the config window: the credential word
    // is the password (the BETA plaintext shape — the protected-store
    // round's own seam).
    let mut server = AuthremServer::new(SEED);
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
            boot_fail(3, b"authrem: config map refused");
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
            // The PQ half: the seed's key pair, minted once at boot
            // (`auth.pqseed` — the server's own secret; absent = the
            // classical server, the honest degrade; a lying shape
            // refuses the boot — never a half-armed PQ wing).
            match srv_auth::vars::pq_seed(&window) {
                Ok(Some(seed)) => server.enable_pq(&seed),
                Ok(None) => {}
                Err(_) => boot_fail(1, b"authrem: bad pqseed fact"),
            }
            if let Ok(facts) = auth_vars(&window) {
                for spec in facts.specs().iter().flatten() {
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
        // word srv-auth's local world seeds — the empty-window
        // default, no surprise).
        let _ = server.add(
            authabi::DEFAULT_USER_NAME.as_bytes(),
            b"",
            authabi::DEFAULT_USER_UID,
            authabi::DEFAULT_USER_GID,
            authabi::AUTH_RIGHTS_ALL as u32,
        );
        nomad::log::log(b"authrem: default principal (facts round)");
    }

    // The NSOCK lane: the session to srv-net, the frame pool, the
    // listen handle on the AUTHR port.
    let calls = match NsClient::new(
        CapHandle(service.handle as usize),
        CapHandle(pool_cap as usize),
        as_cap,
    ) {
        Ok(calls) => calls,
        Err(_) => boot_fail(3, b"authrem: net session refused"),
    };
    let mut calls = calls;
    let frames = match NetPool::new(pool_cap, as_cap.0 as u64) {
        Ok(frames) => frames,
        Err(_) => boot_fail(3, b"authrem: net pool refused"),
    };
    let mut frames = frames;
    let listen = netsockabi::Request::listen(1, PORT);
    let handle = match calls.call(&listen, u64::MAX) {
        Ok(reply) if reply.status == netsockabi::NS_OK && reply.r0 != 0 => reply.r0,
        _ => boot_fail(3, b"authrem: listen refused"),
    };

    // The session-plane door (drained each round — the datagram wing
    // is the service; the door is the birthright's own word).
    let mut loop_door = match ServerLoop::bind_conveyed(CapHandle(door_entry.handle as usize), as_cap) {
        Ok(l) => l,
        Err(_) => boot_fail(3, b"authrem: server loop refused"),
    };
    let mut door_handler = DatagramOnly;

    // The service loop: drain the door, poll the listen lane, answer
    // every datagram (RECV → handle → SEND_TO), yield between rounds.
    let mut tag = 2u64;
    let mut poll_fails = 0u32;
    loop {
        let _ = loop_door.poll_once(&mut door_handler);
        // The readiness probe of the listen lane.
        let poll = netsockabi::Request::poll(tag, handle);
        tag = tag.wrapping_add(1);
        let ready = match calls.call(&poll, u64::MAX) {
            Ok(reply) if reply.status == netsockabi::NS_OK => {
                poll_fails = 0;
                reply.r0 != 0
            }
            other => {
                // A refused probe: the NS status or the transport word.
                poll_fails += 1;
                if poll_fails == 1 {
                    log_code(
                        b"authrem: poll",
                        match other {
                            Ok(reply) => reply.status,
                            Err(word) => word,
                        },
                    );
                }
                if poll_fails >= POLL_FAILS_MAX {
                    boot_fail(4, b"authrem: lane died");
                }
                nomad::task::task_yield();
                continue;
            }
        };
        if !ready {
            nomad::task::task_yield();
            continue;
        }
        // One datagram: RECV into a pool slot, answer through the
        // same pool's next free slot.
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
                    let decoded = authrabi::Word::decode(&buf[..len]);
                    if decoded.is_none() {
                        // Not an AUTHR word: dropped, but on the record.
                        log_code(b"authrem: bad dg", len as u64);
                    }
                    if let Some(word) = decoded {
                        let answer = server.handle(&word, now_ms());
                        let mut out = [0u8; authrabi::DGRAM_MAX];
                        if let Some(n) = answer.encode(&mut out) {
                            let send = netsockabi::Request::send_to(
                                tag,
                                handle,
                                n as u64,
                                origin,
                            );
                            tag = tag.wrapping_add(1);
                            // The answer rides the same slot's page
                            // (the datagram's own budget).
                            if frames.write(slot, &out[..n]).is_ok() {
                                let _ = calls.call(&send, cap);
                            }
                        }
                    }
                }
            }
            Ok(reply) if reply.status == netsockabi::NS_OK => {
                // An empty word mid-round (the datagram went between
                // the probe and the take): the next poll's discipline.
            }
            other => {
                // A refused RECV (the NS status or the transport word):
                // on the record, and the quantum handed over — POLL may
                // keep answering "ready" while the RECV keeps refusing,
                // and the old silent arm spun the CPU without a word.
                log_code(
                    b"authrem: recv",
                    match other {
                        Ok(reply) => reply.status,
                        Err(word) => word,
                    },
                );
                frames.put(slot);
                nomad::task::task_yield();
                continue;
            }
        }
        frames.put(slot);
    }
}
