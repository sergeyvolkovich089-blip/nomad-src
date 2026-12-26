//! srv-perm's entry binary — the composition root (the nomad port,
//! the iter-14 loader split): the **gate server**. The decisions live
//! in the library (the AUTHORIZE dispatcher, the local gate, the
//! facts reader); this file only parses the boot tranche, arms the
//! gate (host: the `perm.*` facts out of the config window; target:
//! the documented defaults — the checking gate over the compiled-in
//! dev key), arms the real frame-read seam (the conveyed record
//! through a one-page read-only window — the srv-auth
//! credential-read discipline) and runs the loop.
//!
//! ## The birthright tranche
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the read/copy windows) |
//! | `ROLE_DOORBELL` | the service channel (the loop parks here) |
//! | `ROLE_CONFIG` | the config VarTable window (the facts round) |
//!
//! **No allocator, no pool, no group**: the gate never maps a frame
//! of its own (the consult's record rides the caller-conveyed cap),
//! never spawns anything (the loader split's whole point), and its
//! verdict machinery is fixed-size (pergate's buffers) — a request
//! cannot move the server's memory at all.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use permgate::{LocalGate, GATE_FRAME_LEN, DEV_PUBKEY};

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::mem;
use nomad::tranche;
use nomad::SysResult;

use srv_perm::serve::FrameSeam;
use srv_perm::shim::{run, LoopWorld};

/// The documented, non-returning exit: `TASK_EXIT` — the nomad kill
/// path (the supervisor's `TASK_EXIT_BIND` watch fires, the process
/// tears down).
fn exit(code: u64) -> ! {
    nomad::task::task_exit(code as usize);
}

/// The boot failure with a voice: the message rides the log ring
/// (KERNEL GAP, PORT.md — nomad has no `SYS_LOG`; the in-process ring
/// is the honest v1), then the exit with its code.
fn boot_fail(code: u64, msg: &[u8]) -> ! {
    nomad::log::log(msg);
    exit(code)
}

/// Fail-fast: a capability server has nothing to unwind into (the
/// exit code 8 is the vocabulary's panic word).
#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"perm: panic");
    exit(8)
}

/// Where the consult's conveyed frame maps, read-only, one call at a
/// time (the srv-auth credential window's own discipline — a page
/// mapped per read and unmapped before the reply; the CONFIG window
/// below keeps its own span).
const GATE_WINDOW: u64 = 0x0000_0002_2000_0000;

/// The page size the whole boot protocol assumes.
const PAGE: usize = 4096;

/// The real frame-read seam: the conveyed record through a one-page
/// read-only window — `CAP_INFO` (the shape check: the cap must name
/// a frame range) + `MEM_MAP` + the fixed copy + `MEM_UNMAP`. The
/// consult's record is the fixed [`GATE_FRAME_LEN`] head of the page;
/// whatever else the frame holds, the gate never reads further (the
/// bounded read is the safety story).
struct FrameReadReal {
    /// The server's own AS cap (the tranche's `ROLE_SELF_AS` — a
    /// conveyed reference): every mapping resolves against it, the
    /// kernel's no-fallback rule.
    as_cap: CapHandle,
}

impl FrameSeam for FrameReadReal {
    fn read_frame(&mut self, cap: u64, out: &mut [u8; GATE_FRAME_LEN]) -> bool {
        // The shape check: the conveyed cap must name a frame range
        // (`CAP_INFO` exposes the object's type — the srv-auth
        // credential-read discipline, verbatim).
        let mut info = [0u8; 32];
        match nomad::cap::cap_info(
            CapHandle(cap as usize),
            CapKind::Ref,
            info.as_mut_ptr() as usize,
            info.len(),
        ) {
            SysResult::Ok(_) => {}
            SysResult::Err(_) => return false,
        }
        if nomad::cap::parse_cap_info(&info).object_type != nomad::cap::kobj::FRAME_RANGE as u64 {
            return false;
        }
        // One page, read-only, this server's own space — the call's
        // own window, unmapped before the reply. Pinned: the caller may
        // die meanwhile.
        if let SysResult::Err(_) = mem::mem_map_pinned(
            CapHandle(cap as usize),
            CapKind::Ref,
            self.as_cap,
            CapKind::Ref,
            GATE_WINDOW as usize,
            Rights::READ,
        ) {
            return false;
        }
        // SAFETY: the window covers exactly the granted frame's first
        // page; the read is bounded by the record's fixed length.
        let window = unsafe { core::slice::from_raw_parts(GATE_WINDOW as *const u8, PAGE) };
        out.copy_from_slice(&window[..GATE_FRAME_LEN]);
        let _ = mem::mem_unmap_kind(self.as_cap, CapKind::Ref, GATE_WINDOW as usize, PAGE);
        true
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // The loader's start arguments: arg0 = the tranche page's VA (arg1
    // = the self-AS handle — the same word the tranche's ROLE_SELF_AS
    // entry records; the tranche is the authority).
    nomad::log::log(b"perm: up (nomad tranche, the gate)");
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = tranche::Tranche::parse(page) else {
        boot_fail(1, b"perm: tranche incomplete");
    };
    let Some(as_entry) = tranche.first(tranche::ROLE_SELF_AS) else {
        boot_fail(1, b"perm: no self-AS in tranche");
    };
    let as_cap = CapHandle(as_entry.handle as usize);
    let Some(doorbell) = tranche.first(tranche::ROLE_DOORBELL) else {
        boot_fail(1, b"perm: no doorbell in tranche");
    };
    let doorbell = CapHandle(doorbell.handle as usize);

    // The gate's facts: the `perm.*` facts out of the config window
    // (the frozen reader — `vars.rs`, host-tested). No window: the
    // documented defaults (the checking gate over the compiled-in dev
    // key). A malformed window refuses to boot — never a silent
    // fallback to a weaker gate.
    let gate = match srv_perm::vars::gate_from_config(&tranche, as_cap) {
        Ok(vars) => LocalGate::new(vars.key, vars.checking),
        Err(srv_perm::vars::GateFactsError::NoWindow) => LocalGate::new(DEV_PUBKEY, true),
        Err(_) => boot_fail(2, b"perm: bad vars window (the closed dictionary)"),
    };
    if !gate.checking {
        nomad::log::log(b"perm: signcheck OFF (development gate)");
    }

    let mut frames = FrameReadReal { as_cap };
    let mut world = LoopWorld { gate: &gate };
    // The loop: the exit word is the supervisor's cue (the srv-auth
    // shape; the dead-client discipline is the shared loop's own).
    let code = run(&mut world, &mut frames, doorbell, as_cap);
    exit(code as u64);
}
