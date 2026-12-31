//! devreg — the stand's Dev registry's thin boot binary (BRIEF-6 §3,
//! PORT.md §4 №8's "Dev-реестр клейма NIC"): the host module
//! `srv_dev::standreg` is the whole server; this file only wires the
//! birthright tranche to it — the discipline is authrem's own (the
//! BRIEF-5 stand binaries' shape).
//!
//! ## The boot wiring
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space |
//! | `ROLE_DOORBELL` | the claim plane's session door (the loop parks here) |
//! | `ROLE_POOL` | the memory pool (the session rings' frames draw from the claimer's own pool — this server draws nothing) |
//! | `ROLE_SERVICE`, badge `DRIVER_EP_BRAND` (aux = ECAM id + service class) | the raised drivers' doors — the claim replies' whole payload |
//!
//! The service: srv-net's `CLAIM_CLASS(net)` arrives over the session
//! plane, the dispatcher (the host module, host-tested) answers with
//! the running driver's door in the reply's cap slot — the join-half
//! of the claim, the stand's deep wire. The cold planes
//! (`ENUM`/`LOAD`/`RELEASE`/`EVENTS`) answer the policy refusal
//! (the whole machine's round owns them — the module docs' own words).
//!
//! ## Exit codes (the supervisor's ledger)
//!
//! | code | meaning |
//! |---|---|
//! | 1 | the birthright was incomplete (a missing role, or a tabled device with no driver door — a wiring lie) |
//! | 3 | reserved for malformed configuration |
//! | 4+ | the loop's error word (0x100 + a kernel code, the shims' convention) |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

// The server's heap (the authrem convention — the stand's own
// discipline: the registry itself allocates nothing, but the session
// plane's library pulls the alloc façade; a static bump answers it).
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

use nomad::cap::{CapHandle, CapKind};
use nomad::server::{Handler, Reply as ServerReply, ServerLoop};
use srv_dev::standreg::StandReg;

fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize)
}

fn boot_fail(code: u64, msg: &[u8]) -> ! {
    nomad::log::log(msg);
    exit(code)
}

#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo) -> ! {
    nomad::log::log(b"devreg: panic");
    exit(8)
}

/// The claim plane under the session plane: one request in, one
/// devabi reply out. The stand hands its single driver sender to
/// the claimant by moving the reference in the reply.
struct DevregHandler {
    reg: StandReg,
}

impl Handler for DevregHandler {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> ServerReply {
        let req = devabi::Request::decode(&data, &caps);
        let reply = self.reg.serve(&req, badge);
        let (mut out_data, mut out_caps) = ([0u64; 4], [devabi::VOID_CAP; 4]);
        reply.encode(&mut out_data, &mut out_caps);
        let door = out_caps[0];
        if door == devabi::VOID_CAP {
            return ServerReply::ok(out_data);
        }
        // The handle disappears from this process after a successful
        // move. A failed send keeps the reference available for retry.
        if nomad::cap::cap_rights(CapHandle(door as usize), CapKind::Ref).ok().is_none() {
            return ServerReply::ok([req.tag, devabi::DEV_E_BUSY, 0, 0]);
        }
        ServerReply::MoveCap { data: out_data, cap: door }
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    nomad::log::log(b"devreg: up (nomad tranche)");
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START (the stand binaries' own contract).
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        boot_fail(1, b"devreg: tranche incomplete");
    };
    let Some(as_entry) = tranche.first(nomad::tranche::ROLE_SELF_AS) else {
        boot_fail(1, b"devreg: no self-AS in tranche");
    };
    let as_cap = CapHandle(as_entry.handle as usize);
    let Some(door_entry) = tranche.first(nomad::tranche::ROLE_DOORBELL) else {
        boot_fail(1, b"devreg: no doorbell in tranche");
    };

    // Each driver door carries the discovered ECAM id (low 16 bits)
    // and its service class (bits 32..47). No slot-specific facts page.
    let mut reg = StandReg::new();
    let mut count = 0usize;
    for entry in tranche.all(nomad::tranche::ROLE_SERVICE) {
        if entry.badge != devabi::DRIVER_EP_BRAND {
            continue;
        }
        if !reg.add_typed(entry.aux, entry.handle) {
            boot_fail(1, b"devreg: invalid driver identity");
        }
        count += 1;
    }
    if count == 0 {
        boot_fail(1, b"devreg: no driver doors");
    }

    // The loop: one park point, DEV_ABI in, replies home (the exit
    // vocabulary the shims' convention owns).
    let mut loop_door = match ServerLoop::bind_conveyed(
        CapHandle(door_entry.handle as usize),
        as_cap,
    ) {
        Ok(l) => l,
        Err(_) => boot_fail(4, b"devreg: server loop refused"),
    };
    let mut handler = DevregHandler { reg };
    let code = match loop_door.run(&mut handler) {
        nomad::server::LoopError::Kernel(c) => 0x100 + c as u64,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    };
    exit(code)
}
