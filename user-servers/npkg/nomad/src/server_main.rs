//! `srv-pkg`: the composition root.
//!
//! Owns `/apps`, speaks `proto/pkg.nidl` on its doorbell, verifies through
//! `srv-keys` and reads archives with the client's own FS session.
//!
//! Two threads: the front answers, the worker does the jobs. Each has its own
//! connections to `srv-fs` and `srv-keys`. `std::fs` is no way to the store: it
//! is one session behind one lock, where the front would wait for the worker's
//! disk, and it knows no forks.
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS`, `ROLE_POOL` | own address space, heap and rings |
//! | `ROLE_DOORBELL` | the service channel |
//! | `ROLE_DOOR_MINT` | the senders the worker and `srv-keys` ring |
//! | `ROLE_SERVICE` `fses`, `keys` | the store's files, the verdicts |
//!
//! In the boot plan its priority must be 100, that of std's threads: the heap's
//! lock is one that yields, and between two priorities it would yield for ever.
//!
//! Exit codes: 1 tranche, 2 a missing service, 3 a refused connection, 4 the
//! store does not open, 5 the loop ended.

#![feature(nomad_ext, rustc_private)]

use std::process::exit;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, OnceLock};
use std::thread;

use npkg_nomad::fs_client::FsClient;
use npkg_nomad::handler::{KEYS_LINE, PkgHandler, WORKER_LINE};
use npkg_nomad::keys_client::KeysClient;
use npkg_nomad::nomad::cap::{CapHandle, CapKind, Rights, cap_mint};
use npkg_nomad::nomad::caps::{handle_of, kind_of};
use npkg_nomad::nomad::server::{ServerLoop, irq_notify, irq_word};
use npkg_nomad::nomad::tranche::{ROLE_DOOR_MINT, ROLE_DOORBELL};
use npkg_nomad::nomad::{SysResult, ipc, time};
use npkg_nomad::real::{
    LANE_FS, LANE_KEYS, LANE_WORKER_FS, LANE_WORKER_KEYS, NomadFs, NomadKeys, NomadServerIo, NomadWorkerIo, Own,
    PageConn, service,
};
use npkg_server::{Lane, Order, Outcome, PkgServer, Progress, Worker};
use npkg_store::{StoreEngine, StoreReader, StoreState};

fn fail(msg: &str, code: i32) -> ! {
    eprintln!("srv-pkg: {msg}");
    exit(code)
}

/// The front's end of the way to the worker.
struct Channels {
    orders: Sender<Order>,
    outcomes: Receiver<Outcome>,
}

impl Lane for Channels {
    fn start(&mut self, order: Order) {
        // The worker ends only with the program.
        let _ = self.orders.send(order);
    }

    fn finished(&mut self) -> Option<Outcome> {
        self.outcomes.try_recv().ok()
    }
}

/// The worker's sender to our own doorbell, where the front sleeps.
static BELL: OnceLock<CapHandle> = OnceLock::new();

/// Tells the front that the job is further. One that finds the doorbell full is
/// not missed: the next one says the same.
fn ring() {
    if let Some(bell) = BELL.get() {
        let _ = irq_notify(*bell, WORKER_LINE);
    }
}

/// The senders this server was started with.
#[derive(Clone, Copy)]
struct Doors {
    own: Own,
    fs: u64,
    keys: u64,
}

/// The second thread: the only writer of the store. `opened` hears first what
/// state it is in.
fn work(
    doors: Doors,
    progress: Arc<Progress>,
    opened: Sender<Result<StoreState, String>>,
    orders: Receiver<Order>,
    outcomes: Sender<Outcome>,
) {
    let own = doors.own;
    let (Some(fs), Some(keys)) =
        (PageConn::open(doors.fs, own, LANE_WORKER_FS), PageConn::open(doors.keys, own, LANE_WORKER_KEYS))
    else {
        let _ = opened.send(Err("no connection for the worker".into()));
        return;
    };
    let mut engine = StoreEngine::new(FsClient::new(fs), KeysClient::new(keys));
    // The one to finish what a power cut left.
    let state = engine.recover().map(|report| {
        for path in report.rebuilt.iter().chain(&report.removed) {
            println!("srv-pkg: put right: {path}");
        }
        for failure in &report.failures {
            println!("srv-pkg: cannot put right: {failure}");
        }
        engine.state().clone()
    });
    let usable = state.is_ok();
    let _ = opened.send(state.map_err(|e| e.to_string()));
    if !usable {
        return;
    }
    let mut worker: Worker<NomadFs, NomadKeys, _> = Worker::new(engine, NomadWorkerIo { own }, progress, ring);
    for order in orders {
        if outcomes.send(worker.run(order)).is_err() {
            return;
        }
        // This one must arrive. The front never waits for us, so it can be
        // waited for.
        if let Some(bell) = BELL.get() {
            let _ = ipc::ipc_send(*bell, CapKind::Ref, irq_word(WORKER_LINE));
        }
    }
}

/// Asks `srv-keys` to ring our own doorbell on every change of trust.
fn watch_keys(keys: &NomadKeys, door_mint: u64) -> bool {
    let rights = Rights::WRITE.union(Rights::TRANSFER);
    let SysResult::Ok(sender) = cap_mint(handle_of(door_mint), kind_of(door_mint), rights, 0) else { return false };
    let word = irq_word(KEYS_LINE) as u64;
    let answer = keys.with_wire(|w| w.exchange([keysabi::KEYS_OP_WATCH, word, 0], Some(CapHandle(sender))));
    matches!(answer, Some([_, keysabi::KEYS_OK, ..]))
}

fn main() {
    let Some(t) = std::os::nomad::rt::tranche() else { fail("bad tranche", 1) };
    let (Some(own), Some(door), Some(mint)) =
        (Own::from_tranche(&t), t.first(ROLE_DOORBELL), t.first(ROLE_DOOR_MINT))
    else {
        fail("tranche incomplete", 1)
    };
    let Some(fs) = service(&t, fsabi::FS_SERVICE_BRAND) else { fail("no fs service", 2) };
    let Some(keys) = service(&t, keysabi::KEYS_SERVICE_BRAND) else { fail("no keys service", 2) };
    match cap_mint(handle_of(mint.handle), kind_of(mint.handle), Rights::WRITE, 0) {
        SysResult::Ok(bell) => BELL.get_or_init(|| CapHandle(bell)),
        SysResult::Err(code) => fail(&format!("no bell for the worker: {code:#x}"), 1),
    };

    let progress = Arc::new(Progress::default());
    let (orders, inbox) = mpsc::channel();
    let (outbox, outcomes) = mpsc::channel();
    let (opened, state) = mpsc::channel();
    let (doors, shared) = (Doors { own, fs, keys }, progress.clone());
    thread::spawn(move || work(doors, shared, opened, inbox, outbox));
    let state = match state.recv() {
        Ok(Ok(state)) => state,
        Ok(Err(e)) => fail(&format!("store: {e}"), 4),
        Err(_) => fail("the worker is gone", 4),
    };

    let Some(front_fs) = PageConn::open(fs, own, LANE_FS) else { fail("srv-fs refused", 3) };
    let Some(front_keys) = PageConn::open(keys, own, LANE_KEYS).map(KeysClient::new) else {
        fail("srv-keys refused", 3)
    };
    // Without a watch a revocation still stops every launch (PREPARE_RUN
    // verifies): only the REVOKED event is lost.
    if !watch_keys(&front_keys, mint.handle) {
        println!("srv-pkg: no keys watch, REVOKED events are off");
    }
    let store = StoreReader::new(FsClient::new(front_fs), front_keys, state);
    // Another number in every life of the server.
    let epoch = match time::time_boot() {
        SysResult::Ok(ticks) => (ticks >> 20) as u32,
        SysResult::Err(_) => 0,
    };
    let lane = Channels { orders, outcomes };
    let mut handler = PkgHandler { server: PkgServer::new(store, NomadServerIo { own, fs }, lane, progress, epoch) };
    let mut server = match ServerLoop::bind_conveyed(handle_of(door.handle), own.aspace) {
        Ok(server) => server,
        Err(e) => fail(&format!("loop: {e:?}"), 5),
    };
    println!("srv-pkg: up");
    let end = server.run(&mut handler);
    fail(&format!("loop ended: {end:?}"), 5)
}
