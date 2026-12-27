//! `srv-pkg`: the composition root (`#![no_std] #![no_main]`).
//!
//! Owns `/apps`, speaks `proto/pkg.nidl` on its doorbell, verifies through
//! `srv-keys` and reads archives with the client's own FS session.
//!
//! Two threads: the front answers, the worker does the jobs. Each has its own
//! connections to `srv-fs` and `srv-keys`; an order and its outcome pass between
//! them through one slot each.
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS`, `ROLE_POOL` | own address space, heap and rings |
//! | `ROLE_DOORBELL` | the service channel |
//! | `ROLE_DOOR_MINT` | the senders the worker and `srv-keys` ring |
//! | `ROLE_SERVICE` `fses`, `keys` | the store's files, the verdicts |
//!
//! Exit codes: 1 tranche, 2 a missing service, 3 a refused connection, 4 the
//! store does not open, 5 the loop ended, 6 no worker.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::sync::Arc;

use nomad::SysResult;
use nomad::cap::{CapHandle, Rights};
use nomad::caps::{handle_of, kind_of};
use nomad::server::{ServerLoop, irq_word};
use nomad::tranche::{ROLE_DOOR_MINT, ROLE_DOORBELL, Tranche};
use npkg_nomad::fs_client::FsClient;
use npkg_nomad::handler::{KEYS_LINE, PkgHandler};
use npkg_nomad::keys_client::KeysClient;
use npkg_nomad::real::{
    LANE_FS, LANE_KEYS, LANE_WORKER_FS, LANE_WORKER_KEYS, Lane, NomadFs, NomadKeys, NomadServerIo, NomadWorkerIo,
    Own, PageConn, service,
};
use npkg_server::{PkgServer, Progress};
use npkg_store::{StoreEngine, StoreReader};

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(format!("srv-pkg: {info}").as_bytes());
    // A fault ends the process. `task_exit` would end this thread only, and a
    // front without its worker answers for ever and does nothing.
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

fn fail(msg: &str, code: usize) -> ! {
    nomad::log::log(msg.as_bytes());
    nomad::task::task_exit(code);
}

/// The second thread.
mod workshop {
    use alloc::boxed::Box;
    use core::ptr::null_mut;
    use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

    use nomad::SysResult;
    use nomad::cap::{CapHandle, CapKind, Rights};
    use nomad::caps::{handle_of, kind_of};
    use nomad::server::{irq_notify, irq_word};
    use npkg_nomad::handler::WORKER_LINE;
    use npkg_nomad::real::{NomadFs, NomadKeys, NomadWorkerIo};
    use npkg_server::{Lane, Order, Outcome, Worker};

    pub type NomadWorker = Worker<NomadFs, NomadKeys, NomadWorkerIo>;

    /// Hashes and pages on the stack, no deep recursion.
    const STACK_BYTES: usize = 256 * 1024;

    #[repr(C, align(16))]
    struct Stack([u8; STACK_BYTES]);
    static mut STACK: Stack = Stack([0; STACK_BYTES]);

    static ORDER: AtomicPtr<Order> = AtomicPtr::new(null_mut());
    static OUTCOME: AtomicPtr<Outcome> = AtomicPtr::new(null_mut());
    static WAKE: AtomicUsize = AtomicUsize::new(0);
    static SENDER: AtomicUsize = AtomicUsize::new(0);

    /// The front's end. The core gives one order at a time, so one slot each
    /// way is enough.
    pub struct Slots;

    impl Lane for Slots {
        fn start(&mut self, order: Order) {
            ORDER.store(Box::into_raw(Box::new(order)), Ordering::Release);
            // The wake latches: a worker not yet asleep finds it.
            let _ = nomad::sleep::sleep_wake(CapHandle(WAKE.load(Ordering::Relaxed)), CapKind::Owned, 1);
        }

        fn finished(&mut self) -> Option<Outcome> {
            take(&OUTCOME)
        }
    }

    fn take<T>(slot: &AtomicPtr<T>) -> Option<T> {
        let ptr = slot.swap(null_mut(), Ordering::Acquire);
        // SAFETY: a slot holds null or a `Box` its other end has let go of, and
        // the swap gives it to one taker.
        (!ptr.is_null()).then(|| *unsafe { Box::from_raw(ptr) })
    }

    /// Tells the front that the job is further. One that finds the doorbell full
    /// is not missed: the next one says the same.
    pub fn ring() {
        let _ = irq_notify(CapHandle(SENDER.load(Ordering::Acquire)), WORKER_LINE);
    }

    extern "C" fn main(worker: u64) -> ! {
        // SAFETY: `start` leaked it for this thread alone.
        let worker = unsafe { &mut *(worker as *mut NomadWorker) };
        let wake = CapHandle(WAKE.load(Ordering::Acquire));
        let sender = CapHandle(SENDER.load(Ordering::Acquire));
        loop {
            let Some(order) = take(&ORDER) else {
                let _ = nomad::sleep::sleep_wait(wake, CapKind::Owned);
                continue;
            };
            let outcome = worker.run(order);
            OUTCOME.store(Box::into_raw(Box::new(outcome)), Ordering::Release);
            // This one must arrive. The front never waits for us, so it can
            // be waited for.
            let _ = nomad::ipc::ipc_send(sender, CapKind::Ref, irq_word(WORKER_LINE));
        }
    }

    pub fn start(worker: NomadWorker, aspace: CapHandle, door_mint: u64) -> Result<Slots, u32> {
        let checked = |r| match r {
            SysResult::Ok(v) => Ok(v),
            SysResult::Err(c) => Err(c),
        };
        let sender = nomad::cap::cap_mint(handle_of(door_mint), kind_of(door_mint), Rights::WRITE, 0);
        SENDER.store(checked(sender)?, Ordering::Release);
        WAKE.store(checked(nomad::sleep::sleep_handle_create())?, Ordering::Release);
        let worker = Box::into_raw(Box::new(worker));
        let stack = core::ptr::addr_of_mut!(STACK) as usize;
        nomad::thread::spawn(
            aspace,
            CapKind::Ref,
            nomad::demux::DEFAULT_PRIO,
            main,
            worker as u64,
            stack + STACK_BYTES,
        )?;
        Ok(Slots)
    }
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
    let (Some(own), Some(door), Some(mint)) =
        (Own::from_tranche(&t), t.first(ROLE_DOORBELL), t.first(ROLE_DOOR_MINT))
    else {
        fail("srv-pkg: tranche incomplete", 1)
    };
    let Some(fs) = service(&t, fsabi::FS_SERVICE_BRAND) else { fail("srv-pkg: no fs service", 2) };
    let Some(keys) = service(&t, keysabi::KEYS_SERVICE_BRAND) else { fail("srv-pkg: no keys service", 2) };
    let connect = |fs_lane: Lane, keys_lane: Lane| -> (NomadFs, NomadKeys) {
        let Some(fs) = PageConn::open(fs, own, fs_lane) else { fail("srv-pkg: srv-fs refused", 3) };
        let Some(keys) = PageConn::open(keys, own, keys_lane) else { fail("srv-pkg: srv-keys refused", 3) };
        (FsClient::new(fs), KeysClient::new(keys))
    };

    let (worker_fs, worker_keys) = connect(LANE_WORKER_FS, LANE_WORKER_KEYS);
    let mut engine = StoreEngine::new(worker_fs, worker_keys);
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

    let (front_fs, front_keys) = connect(LANE_FS, LANE_KEYS);
    // Without a watch a revocation still stops every launch (PREPARE_RUN
    // verifies): only the REVOKED event is lost.
    if !watch_keys(&front_keys, mint.handle) {
        nomad::log::log(b"srv-pkg: no keys watch, REVOKED events are off");
    }
    let store = StoreReader::new(front_fs, front_keys, engine.state().clone());
    let progress = Arc::new(Progress::default());
    let worker = workshop::NomadWorker::new(engine, NomadWorkerIo { own }, progress.clone(), workshop::ring);
    let lane = match workshop::start(worker, own.aspace, mint.handle) {
        Ok(lane) => lane,
        Err(code) => fail(&format!("srv-pkg: no worker: {code:#x}"), 6),
    };
    // Another number in every life of the server.
    let epoch = match nomad::time::time_boot() {
        SysResult::Ok(ticks) => (ticks >> 20) as u32,
        SysResult::Err(_) => 0,
    };
    let mut handler = PkgHandler { server: PkgServer::new(store, NomadServerIo { own }, lane, progress, epoch) };
    let mut server = match ServerLoop::bind_conveyed(handle_of(door.handle), own.aspace) {
        Ok(server) => server,
        Err(e) => fail(&format!("srv-pkg: loop: {e:?}"), 5),
    };
    nomad::log::log(b"srv-pkg: up");
    let end = server.run(&mut handler);
    fail(&format!("srv-pkg: loop ended: {end:?}"), 5)
}
