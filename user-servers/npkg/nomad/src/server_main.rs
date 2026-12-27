//! `srv-pkg`: the composition root (`#![no_std] #![no_main]`).
//!
//! Owns `/apps`, speaks `proto/pkg.nidl` on its doorbell, verifies through
//! `srv-keys` and reads archives with the client's own FS session.
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS`, `ROLE_POOL` | own address space, heap and rings |
//! | `ROLE_DOORBELL` | the service channel |
//! | `ROLE_DOOR_MINT` | the sender `srv-keys` rings on a revocation (optional) |
//! | `ROLE_SERVICE` `fses`, `keys` | the store's files, the verdicts |
//!
//! Exit codes: 1 tranche, 2 a missing service, 3 a refused connection, 4 the
//! store does not open, 5 the loop ended.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;

use nomad::SysResult;
use nomad::cap::{CapHandle, Rights};
use nomad::caps::{handle_of, kind_of};
use nomad::server::{ServerLoop, irq_word};
use nomad::tranche::{ROLE_DOOR_MINT, ROLE_DOORBELL, Tranche};
use npkg_nomad::fs_client::FsClient;
use npkg_nomad::handler::{KEYS_LINE, PkgHandler};
use npkg_nomad::keys_client::KeysClient;
use npkg_nomad::real::{LANE_FS, LANE_KEYS, NomadKeys, NomadServerIo, Own, PageConn, service};
use npkg_server::PkgServer;
use npkg_store::StoreEngine;

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"srv-pkg: panic");
    nomad::task::task_exit(101);
}

fn fail(msg: &str, code: usize) -> ! {
    nomad::log::log(msg.as_bytes());
    nomad::task::task_exit(code);
}

/// Asks `srv-keys` to ring our own doorbell on every change of trust.
fn watch_keys(keys: &NomadKeys, door_mint: u64) -> bool {
    let rights = Rights::WRITE.union(Rights::TRANSFER);
    let sender = match nomad::cap::cap_mint(handle_of(door_mint), kind_of(door_mint), rights, 0) {
        SysResult::Ok(h) => CapHandle(h),
        SysResult::Err(_) => return false,
    };
    let word = irq_word(KEYS_LINE) as u64;
    let answer = keys.with_wire(|w| w.exchange([keysabi::KEYS_OP_WATCH, word, 0], Some(sender)));
    matches!(answer, Some([_, keysabi::KEYS_OK, ..]))
}

#[unsafe(no_mangle)]
extern "C" fn _start(tranche_va: usize) -> ! {
    // SAFETY: the loader maps the tranche page for the process's life.
    if !unsafe { libmalloc::global::init_from_tranche(tranche_va) } {
        fail("srv-pkg: no heap", 1);
    }
    // SAFETY: as above.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let Some(t) = Tranche::parse(page) else { fail("srv-pkg: bad tranche", 1) };
    let (Some(own), Some(door)) = (Own::from_tranche(&t), t.first(ROLE_DOORBELL)) else {
        fail("srv-pkg: tranche incomplete", 1)
    };
    let Some(fs) = service(&t, fsabi::FS_SERVICE_BRAND) else { fail("srv-pkg: no fs service", 2) };
    let Some(keys) = service(&t, keysabi::KEYS_SERVICE_BRAND) else { fail("srv-pkg: no keys service", 2) };
    let Some(fs) = PageConn::open(fs, own, LANE_FS) else { fail("srv-pkg: srv-fs refused", 3) };
    let Some(keys) = PageConn::open(keys, own, LANE_KEYS) else { fail("srv-pkg: srv-keys refused", 3) };

    // Without a watch a revocation still stops every launch (PREPARE_RUN
    // verifies): only the REVOKED event is lost.
    let keys = KeysClient::new(keys);
    if !t.first(ROLE_DOOR_MINT).is_some_and(|mint| watch_keys(&keys, mint.handle)) {
        nomad::log::log(b"srv-pkg: no keys watch, REVOKED events are off");
    }

    let mut engine = StoreEngine::new(FsClient::new(fs), keys);
    // The only writer of the store, so the one to finish what a power cut left.
    match engine.recover() {
        Ok(report) => {
            for path in report.rebuilt.iter().chain(&report.removed) {
                nomad::log::log(format!("srv-pkg: put right: {path}").as_bytes());
            }
            for failure in &report.failures {
                nomad::log::log(format!("srv-pkg: cannot put right: {failure}").as_bytes());
            }
        }
        Err(e) => fail(&format!("srv-pkg: store: {e}"), 4),
    }
    let mut handler = PkgHandler { server: PkgServer::new(engine, NomadServerIo { own }) };
    let mut server = match ServerLoop::bind_conveyed(handle_of(door.handle), own.aspace) {
        Ok(server) => server,
        Err(e) => fail(&format!("srv-pkg: loop: {e:?}"), 5),
    };
    nomad::log::log(b"srv-pkg: up");
    let end = server.run(&mut handler);
    fail(&format!("srv-pkg: loop ended: {end:?}"), 5)
}
