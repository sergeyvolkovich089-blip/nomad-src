//! srv-keys' entry binary — the composition root (KEYS.md, stage 2):
//! parses the boot tranche, reads the `perm.*` facts (the signature
//! gate's mode and the system key — the same page SRV.Perm reads),
//! arms the real frame and clock seams and runs the loop.
//!
//! ## The birthright tranche
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the frame windows) |
//! | `ROLE_DOORBELL` | the service channel (the loop parks here) |
//! | `ROLE_POOL` | the heap's pages |
//! | `ROLE_CONFIG` | the `perm.*` facts page (optional: the defaults) |
//!
//! The loader's door (`pgsv`) is this server's door under the gate's
//! brand: exec's consult arrives here unchanged.
//!
//! ## The anchors
//!
//! The system key (the facts' `perm.key.w0..w3`, else the published dev
//! identity) is the one anchor, holding `APP_SIGN | CA`, always in
//! force: it is what the build signs the system images with. No root
//! (`KEY_ROTATE`) and no platform key exist yet, so nothing can switch
//! the developer mode on: the platform key is generated at install
//! (KEYS.md §7).
//!
//! ## Exit codes
//!
//! | code | meaning |
//! |---|---|
//! | 1 | the tranche is incomplete |
//! | 2 | the facts window is malformed |
//! | 3 | the heap could not be armed |
//! | 0x100+ | the loop's error word |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec;

use libtrust::{purpose, Anchor, KeyId};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::SysResult;
use permgate::DEV_PUBKEY;
use srv_keys::core::{Clock, Frames, Keys, Snapshot};

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"keys: panic");
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

fn fail(tag: &[u8], code: usize) -> ! {
    nomad::log::log(tag);
    nomad::task::task_exit(code);
}

/// Where a client's frame maps for one read or write: a page at a time,
/// unmapped before the reply (the gate's own discipline).
const FRAME_WINDOW: u64 = 0x0000_0002_2000_0000;
const PAGE: usize = 4096;

/// The client frames: shape-checked (it must be a frame range), mapped
/// into our own space, copied, unmapped.
struct RealFrames {
    as_cap: CapHandle,
}

impl RealFrames {
    fn is_frame(cap: u64) -> bool {
        let mut info = [0u8; 32];
        let h = nomad::caps::handle_of(cap);
        let k = nomad::caps::kind_of(cap);
        match nomad::cap::cap_info(h, k, info.as_mut_ptr() as usize, info.len()) {
            SysResult::Ok(_) => {}
            SysResult::Err(_) => return false,
        }
        nomad::cap::parse_cap_info(&info).object_type == nomad::cap::kobj::FRAME_RANGE as u64
    }

    fn map(&self, cap: u64, rights: Rights) -> bool {
        matches!(
            nomad::mem::mem_map(
                nomad::caps::handle_of(cap),
                nomad::caps::kind_of(cap),
                self.as_cap,
                CapKind::Ref,
                FRAME_WINDOW as usize,
                rights,
            ),
            SysResult::Ok(_)
        )
    }

    fn unmap(&self) {
        let _ = nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, FRAME_WINDOW as usize, PAGE);
    }
}

impl Frames for RealFrames {
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<(), ()> {
        if out.len() > PAGE || !Self::is_frame(cap) || !self.map(cap, Rights::READ) {
            return Err(());
        }
        // The client may write meanwhile: the copy is volatile.
        for (i, byte) in out.iter_mut().enumerate() {
            // SAFETY: the window covers the frame's first page, `out` is at most one page.
            *byte = unsafe { core::ptr::read_volatile((FRAME_WINDOW as *const u8).add(i)) };
        }
        self.unmap();
        Ok(())
    }

    fn write_frame(&mut self, cap: u64, data: &[u8]) -> Result<(), ()> {
        if data.len() > PAGE || !Self::is_frame(cap) || !self.map(cap, Rights::READ.union(Rights::WRITE)) {
            return Err(());
        }
        for (i, byte) in data.iter().enumerate() {
            // SAFETY: as above; the mapping is writable.
            unsafe { core::ptr::write_volatile((FRAME_WINDOW as *mut u8).add(i), *byte) };
        }
        self.unmap();
        Ok(())
    }

    fn drop_cap(&mut self, cap: u64) {
        let handle = nomad::caps::handle_of(cap);
        let _ = match nomad::caps::kind_of(cap) {
            CapKind::Owned => nomad::cap::cap_destroy_owned(handle),
            _ => nomad::cap::cap_destroy(handle),
        };
    }
}

/// The wall clock: UTC nanoseconds once srv-timer has sampled the RTC,
/// shifted to the 1601 anchor certificates use. Nothing before that.
struct RealClock;

const UNIX_TO_1601_SECS: u64 = 11_644_473_600;

impl Clock for RealClock {
    fn now(&self) -> Option<u64> {
        match nomad::time::time_realtime() {
            SysResult::Ok(ns) if ns as u64 != 0 => {
                Some((ns as u64 / 1_000_000_000 + UNIX_TO_1601_SECS).saturating_mul(1_000_000_000))
            }
            _ => None,
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // SAFETY: the loader mapped the tranche page before TASK_START.
    if !unsafe { libmalloc::global::init_from_tranche(arg0) } {
        nomad::task::task_exit(3);
    }
    // SAFETY: the loader mapped the tranche page at `arg0` for the process's life.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, PAGE) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        fail(b"keys: tranche incomplete", 1);
    };
    let (Some(as_entry), Some(bell)) =
        (tranche.first(nomad::tranche::ROLE_SELF_AS), tranche.first(nomad::tranche::ROLE_DOORBELL))
    else {
        fail(b"keys: tranche incomplete", 1);
    };
    let as_cap = CapHandle(as_entry.handle as usize);
    let doorbell = CapHandle(bell.handle as usize);

    // The facts: a malformed window refuses to boot (never a silent
    // fallback to a weaker gate); no window is the documented default.
    let (checking, key) = match srv_perm::vars::gate_from_config(&tranche, as_cap) {
        Ok(v) => (v.checking, v.key),
        Err(srv_perm::vars::GateFactsError::NoWindow) => (true, DEV_PUBKEY),
        Err(_) => fail(b"keys: bad facts window (the closed dictionary)", 2),
    };
    let anchors = vec![Anchor::ed25519(key, purpose::APP_SIGN | purpose::CA, 0, 255)];
    // No platform key yet (generated at install): the zero device never
    // matches a developer-mode statement.
    let snapshot = Snapshot::new(anchors, KeyId([0; 32]));
    let mut keys = Keys::new(RealFrames { as_cap }, RealClock, snapshot);
    keys.signcheck = checking;
    if !checking {
        nomad::log::log(b"keys: signcheck OFF (development gate)");
    }
    nomad::log::log(b"keys: up (public plane, the gate dialect)");
    let code = srv_keys::serve::run(&mut keys, doorbell, as_cap);
    nomad::log::log(b"keys: loop ended");
    nomad::task::task_exit(code as usize);
}
