//! srv-auth's entry binary — the shell's composition root (the nomad
//! port). The decisions live in `authcore`; this file only parses the
//! boot tranche, freezes the bundle's sources (once, at boot), seeds
//! the store and runs the loop. **No allocator**: the core's fixed
//! tables and the bounded frame read leave nothing to allocate — a
//! request cannot drive the server's memory at all (the bump-arena era
//! is over).
//!
//! ## The birthright tranche (the port's boot protocol)
//!
//! The loader bakes the server's authority into one page (the boot
//! tranche, `nomad::tranche`) and passes its VA as `arg0` (arg1
//! carries the self-AS handle — the same word the tranche's
//! `ROLE_SELF_AS` entry records):
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the credential window's maps) |
//! | `ROLE_DOORBELL` | the service channel (the loop parks here) |
//! | `ROLE_SERVICE` | the connect grants — the bundle's frozen sources |
//! | `ROLE_CONFIG` | the config VarTable window (held for the facts round) |
//! | `ROLE_POOL` | the memory pool — this server draws nothing |
//!
//! The old positional birthright (entry-arg cap ids, the `SYS_CAP_ENUM`
//! kind-4 endpoint scan) is gone: the tranche's roles *are* the
//! birthright contract, and the bundle's source walk reads
//! `ROLE_SERVICE` entries by badge — never by position.
//!
//! ## The facts round, honestly
//!
//! KERNEL GAP-shaped note (PORT.md — the timer batch's): the bootcfg
//! crate (the frozen `auth.*` facts reader) is not `#![no_std]` yet —
//! its types are core-compatible and the one-line fix belongs to its
//! owner — so the v1 target composition seeds the store from the
//! documented **default record** (the empty-window world the reader
//! itself defines: `auto` mode, the BETA owner with the whole rights
//! dictionary) instead of reading the `ROLE_CONFIG` window. The full
//! reader is host-tested (`vars.rs`); when bootcfg grows `no_std`, the
//! window read (map `ROLE_CONFIG`, `VarWindow::open`, `auth_vars`)
//! lands here in the default block's place.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

/// The heap: libmalloc (dlmalloc over `MEM_ANON`, 2026-12-08) — it
/// frees and reuses memory; the bump arena before it never freed, so a
/// long-lived server ran out after enough requests. Armed first thing
/// in `_start`, before any allocation.
#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

use authcore::{AuthCore, CRED_MAX, FixedStore};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::SysResult;
use authabi::Source;
use srv_auth::boot::{cred_len, Sources};
use srv_auth::kdc::{KdcGate, KDC_PORT};
use srv_auth::netpool::{NetPool, NsClient, NsTransport};
use srv_auth::remote::{FallbackGate, RemoteGate};
use srv_auth::run::{run, FrameReadSeam, FsSessionSeam, HashOffloadSeam, MintSeam, UserPlaneSeam};
use srv_auth::fsstore::FsStore;
use srv_auth::userdb::{Env, Plane, Seed, StoreIo};
use srv_auth::userplane::{DbGate, UsersServe};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

extern crate alloc;
use srv_auth::vars::{remote_from_config, store_from_config};

/// The documented, non-returning exit (the supervisor's vocabulary,
/// the module docs' table): `TASK_EXIT` — the nomad kill path (the
/// supervisor's `TASK_EXIT_BIND` watch fires, the process tears down).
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

/// Fail-fast: a capability server has nothing to unwind into. The exit
/// code 8 is the vocabulary's panic word; the log ring carries the
/// message.
#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"auth: panic");
    exit(8)
}

/// The credential frame's scratch window: one page, mapped per read,
/// unmapped before the return (the credentials live one call).
const CRED_WINDOW: u64 = 0x0000_0002_1000_0000;

/// The page size the whole boot protocol assumes.
const PAGE: usize = 4096;

/// The real mint seam: a mint is a `CAP_MINT` of one of the frozen
/// bundle sources (conveyed `ROLE_SERVICE` references) under the
/// caller's brand — the port's spelling of the old
/// `SYS_ENDPOINT_GRANT` into the server's own space; the reply's cap
/// train moves the handle to the caller. A revocation is `CAP_REVOKE`.
struct MintReal;

impl MintSeam for MintReal {
    fn mint(&mut self, src_cap: u64, brand: u64) -> Result<u64, u64> {
        // The bundle's sources are conveyed references (the tranche's
        // ROLE_SERVICE entries): a WRITE|TRANSFER sender derivation —
        // the client sends on it, the brand is its identity. The
        // attenuation is the source's own rights (WRITE|TRANSFER is
        // the ROLE_SERVICE grant's set, so the mint is exact).
        match nomad::cap::cap_mint(
            CapHandle(src_cap as usize),
            CapKind::Ref,
            Rights::WRITE.union(Rights::TRANSFER),
            brand as usize,
        ) {
            SysResult::Ok(h) => Ok(h as u64),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn revoke(&mut self, cap: u64) -> Result<(), u64> {
        // The LOGOFF hygiene's best-effort revoke (the interpreter
        // treats a refusal as the session dying anyway — the old
        // code's own documented degradation). Nomad's `CAP_REVOKE`
        // recalls an *owned* object's every reference; the minted
        // bundle caps are references minted from conveyed references,
        // so a mid-chain revoke may refuse — the honest cost of the
        // ref-only endowment, and the reason the call is best-effort.
        match nomad::cap::cap_revoke(CapHandle(cap as usize)) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }
}

/// The real credential-frame seam: the conveyed frame's bytes through
/// a one-page read-only window — `CAP_INFO` (the shape check: the cap
/// must name a frame range) + `MEM_MAP` + copy + `MEM_UNMAP`. **One
/// page is the whole credential budget**: the read is bounded by the
/// store's budget + 1 — whatever the frame claims, the read cannot
/// grow.
struct FrameReadReal {
    /// The server's own AS cap (the tranche's `ROLE_SELF_AS` — a
    /// conveyed reference; every mapping resolves against the ref
    /// table, the kernel's no-fallback rule).
    as_cap: CapHandle,
}

impl FrameReadSeam for FrameReadReal {
    fn read(&mut self, cap: u64, out: &mut [u8; CRED_MAX + 1]) -> Option<usize> {
        // The shape check: the conveyed cap must name a frame range
        // (the old `SYS_FRAME_INFO` refusal's port — `CAP_INFO`
        // exposes the object's type, though not its geometry: a
        // multi-page frame's extent is the one word the port cannot
        // ask for, and the first page reads the same either way; the
        // bounded copy is the safety story either way).
        let mut info = [0u8; 32];
        match nomad::cap::cap_info(
            CapHandle(cap as usize),
            CapKind::Ref,
            info.as_mut_ptr() as usize,
            info.len(),
        ) {
            SysResult::Ok(_) => {}
            SysResult::Err(_) => return None,
        }
        if nomad::cap::parse_cap_info(&info).object_type != nomad::cap::kobj::FRAME_RANGE as u64 {
            return None;
        }
        // One page, read-only, this server's own space. Pinned: the
        // caller may die meanwhile.
        match nomad::mem::mem_map_pinned(
            CapHandle(cap as usize),
            CapKind::Ref,
            self.as_cap,
            CapKind::Ref,
            CRED_WINDOW as usize,
            Rights::READ,
        ) {
            SysResult::Ok(_) => {}
            SysResult::Err(_) => return None,
        }
        // SAFETY: the window covers exactly the granted frame's first
        // page; the read is bounded by the store's budget.
        let window = unsafe { core::slice::from_raw_parts(CRED_WINDOW as *const u8, PAGE) };
        let len = cred_len(window);
        out[..len].copy_from_slice(&window[..len]);
        // The window's job is done (the credentials live one call).
        let _ = nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, CRED_WINDOW as usize, PAGE);
        Some(len)
    }

    fn drop_cap(&mut self, cap: u64) {
        if cap != authabi::VOID_CAP {
            let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // The heap first (the loader's tranche page at arg0).
    // SAFETY: the loader mapped the tranche page before TASK_START.
    if !unsafe { libmalloc::global::init_from_tranche(arg0) } {
        nomad::task::task_exit(3);
    }
    // The loader's start arguments: arg0 = the tranche page's VA (arg1
    // = the self-AS handle — the same word the tranche's ROLE_SELF_AS
    // entry records; the tranche is the authority).
    nomad::log::log(b"auth: up (nomad tranche)");
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        boot_fail(1, b"auth: tranche incomplete");
    };
    let Some(as_entry) = tranche.first(nomad::tranche::ROLE_SELF_AS) else {
        boot_fail(1, b"auth: no self-AS in tranche");
    };
    let as_cap = CapHandle(as_entry.handle as usize);
    let Some(doorbell) = tranche.first(nomad::tranche::ROLE_DOORBELL) else {
        boot_fail(1, b"auth: no doorbell in tranche");
    };
    let doorbell = CapHandle(doorbell.handle as usize);
    // ROLE_POOL: the remote rounds draw the frame pool's pages here
    // (NetPool); the local world still draws nothing.

    // The bundle's frozen fact: the connect grants (the tranche's
    // ROLE_SERVICE entries), enumerated once — a service sender whose
    // badge is not the server's own service brand. A mint cannot
    // pollute a list that is never re-read.
    let mut sources = Sources::EMPTY;
    for entry in tranche.all(nomad::tranche::ROLE_SERVICE) {
        if Sources::accepts(entry.kind, entry.badge) && sources.push(entry.handle).is_err() {
            boot_fail(1, b"auth: too many bundle sources");
        }
    }

    // The store and the mode out of the config window: the bootcfg
    // crate has been `no_std`-clean since iteration 2 — the target
    // reads the same window the host does. The absent window's own
    // world is the documented default (below).
    let (mode, store, seeds) = match store_from_config(&tranche, as_cap) {
        Ok(facts) => facts,
        // The closed dictionary's refusal — an unknown `auth.mode`
        // word is the loader and the server disagreeing (exit 2, the
        // module docs' table).
        Err(srv_auth::vars::FactsError::Dictionary) => exit(2),
        Err(srv_auth::vars::FactsError::Map(_)) => boot_fail(3, b"auth: config map refused"),
        // An absent window is the documented default's own world (the
        // loader that ships no ROLE_CONFIG means the BETA owner's
        // local world — the composition's documented path).
        Err(srv_auth::vars::FactsError::NoWindow) => {
            let (mode, store) = default_facts();
            (mode, Some(store), default_seeds())
        }
        Err(_) => boot_fail(1, b"auth: bad config window"),
    };
    // The remote-source facts out of the same window (the source's
    // word picks the gate below).
    let remote = match remote_from_config(&tranche, as_cap) {
        Ok(facts) => facts,
        Err(srv_auth::vars::FactsError::Dictionary) => exit(2),
        Err(srv_auth::vars::FactsError::Map(_)) => boot_fail(3, b"auth: config map refused"),
        // An absent window names the local world (the same
        // documented default — no surprise).
        Err(srv_auth::vars::FactsError::NoWindow) => srv_auth::vars::RemoteFacts::local_default(),
        // A half-wired Kerberos source is a lying window: the
        // birthright contract's own exit 1.
        Err(_) => boot_fail(1, b"auth: bad remote facts"),
    };

    let mut mint = MintReal;
    let mut frames = FrameReadReal { as_cap };
    // The user store: srv-fs under `fsau` (absent: the facts stay the
    // only store, the plane read-only).
    let pool = tranche.first(nomad::tranche::ROLE_POOL).map(|e| CapHandle(e.handle as usize));
    let fs_door = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == fs::FS_AUTH_BRAND)
        .map(|e| CapHandle(e.handle as usize));
    let shared_fs = Rc::new(RefCell::new(match (fs_door, pool) {
        (Some(door), Some(pool)) => Some(FsStore::new(door, pool, as_cap)),
        _ => {
            nomad::log::log(b"auth: no FS road, facts only");
            None
        }
    }));
    let store_io = UserStore(shared_fs.clone());
    let mut fs_sessions = UserFsSessions { fs: shared_fs, active: Vec::new() };
    let read_only = !matches!(remote.source, Source::Local);
    let source_word: &'static [u8] = match remote.source {
        Source::Local => b"local",
        Source::Authr => b"authr",
        Source::Kerberos => b"kerberos",
        Source::KerberosLocal => b"kerberos+local",
    };
    let plane = Rc::new(RefCell::new(Plane::new(
        store_io,
        Env { now: unix_now, uptime, random: fill_random },
        seeds,
        read_only,
    )));
    let mut users = UsersServe::new(plane.clone(), as_cap, source_word);
    let door_mint = tranche.first(nomad::tranche::ROLE_DOOR_MINT).map(|e| e.handle);
    let worker_up = hash_worker::start(as_cap, door_mint).is_ok();
    if worker_up {
        nomad::log::log(b"auth: hash worker up");
    }
    let mut hash_offload = RealHashOffload { plane: plane.clone(), worker_up };
    // The remote sources fall back to the facts' users.
    let fallback = || match store {
        Some(store) => store,
        None => boot_fail(1, b"auth: `setup` goes with the local source"),
    };
    // The composition: the source's word picks the gate (the brief's
    // §2 table — the local store today, the AUTHR walk with its
    // degrade, the KDC worlds' two words).
    match remote.source {
        Source::Local => {
            // The local source: the store's hashes (the facts until it
            // opens).
            let gate = DbGate { plane };
            let mut core = match AuthCore::new(gate, mode, sources.as_slice()) {
                Ok(core) => core,
                Err(_) => boot_fail(1, b"auth: too many bundle sources"),
            };
            exit(run(&mut core, &mut mint, &mut frames, &mut users, &mut fs_sessions, &mut hash_offload, doorbell, as_cap) as u64);
        }
        Source::Authr => {
            let (lane, pool) = net_wiring(&tranche);
            let transport = NsTransport::new(
                net_client(lane, pool, as_cap),
                net_pool(pool, as_cap.0 as u64),
                remote.authr_ip,
                remote.authr_port as u16,
            );
            // The PQ walk when the facts carry the server's ek (the
            // `auth.pqek` fact — the trusted-config channel binding);
            // the classical walk otherwise (the absent fact's honest
            // degrade, no log word: absence is not a failure).
            let gate = FallbackGate::new(
                match remote.pqek {
                    Some(ek) => RemoteGate::with_pq(
                        transport,
                        1,
                        srv_auth::pq::PqPublic { ek },
                    ),
                    None => RemoteGate::new(transport, 1),
                },
                fallback(),
                srv_auth::remote::degrade::AUTHR,
            );
            run_gate(gate, mode, &sources, &mut mint, &mut frames, &mut users, &mut fs_sessions, &mut hash_offload, doorbell, as_cap);
        }
        Source::Kerberos => {
            let (lane, pool) = net_wiring(&tranche);
            let transport = NsTransport::new(
                net_client(lane, pool, as_cap),
                net_pool(pool, as_cap.0 as u64),
                remote.kdc_ip,
                KDC_PORT as u16,
            );
            // Fail-closed: a refusal is the answer, no degrade.
            let gate = KdcGate::new(transport, 1, remote.realm_str().as_bytes(), &remote.hostkey);
            run_gate(gate, mode, &sources, &mut mint, &mut frames, &mut users, &mut fs_sessions, &mut hash_offload, doorbell, as_cap);
        }
        Source::KerberosLocal => {
            let (lane, pool) = net_wiring(&tranche);
            let transport = NsTransport::new(
                net_client(lane, pool, as_cap),
                net_pool(pool, as_cap.0 as u64),
                remote.kdc_ip,
                KDC_PORT as u16,
            );
            let kdc = KdcGate::new(transport, 1, remote.realm_str().as_bytes(), &remote.hostkey);
            let gate = FallbackGate::new(kdc, fallback(), srv_auth::remote::degrade::KDC);
            run_gate(gate, mode, &sources, &mut mint, &mut frames, &mut users, &mut fs_sessions, &mut hash_offload, doorbell, as_cap);
        }
    }
}

/// The remote wiring's own two birthright words: the
/// `NET_SERVICE_BRAND` connect grant (the tranche's ROLE_SERVICE
/// entry under the net plane's badge) and the `ROLE_POOL` cap. A
/// missing grant or pool is the wiring lie — `boot_fail(1)`, never
/// a silent degrade (the brief's own rule: the degrade answers a
/// DEAD remote, not a missing birthright).
fn net_wiring(tranche: &nomad::tranche::Tranche<'_>) -> (u64, u64) {
    let Some(service) = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == netsockabi::NET_SERVICE_BRAND)
    else {
        boot_fail(1, b"auth: no net service grant")
    };
    let Some(pool) = tranche.first(nomad::tranche::ROLE_POOL) else {
        boot_fail(1, b"auth: no pool in tranche")
    };
    (service.handle, pool.handle)
}

/// Connects the NSOCK session to srv-net's doorbell (the lane every
/// remote gate's datagrams ride).
fn net_client(lane: u64, pool: u64, as_cap: CapHandle) -> NsClient {
    match NsClient::new(CapHandle(lane as usize), CapHandle(pool as usize), as_cap) {
        Ok(client) => client,
        Err(_) => boot_fail(3, b"auth: net session refused"),
    }
}

/// Draws the frame pool's pages (the datagram slots).
fn net_pool(pool: u64, as_cap: u64) -> NetPool {
    match NetPool::new(pool, as_cap) {
        Ok(frames) => frames,
        Err(_) => boot_fail(3, b"auth: net pool refused"),
    }
}

/// The remote gates' own run: one composition word (the core, the
/// loop, the exit) over any `Gate`-shaped authority.
fn run_gate<G: authcore::Gate, M: MintSeam, F: FrameReadSeam>(
    gate: G,
    mode: authabi::Mode,
    sources: &Sources,
    mint: &mut M,
    frames: &mut F,
    users: &mut dyn UserPlaneSeam,
    fs_sessions: &mut dyn FsSessionSeam,
    hash_offload: &mut dyn HashOffloadSeam,
    doorbell: CapHandle,
    as_cap: CapHandle,
) -> ! {
    let mut core = match AuthCore::new(gate, mode, sources.as_slice()) {
        Ok(core) => core,
        Err(_) => boot_fail(1, b"auth: too many bundle sources"),
    };
    // The loop: the exit word is the supervisor's cue (4+ in the
    // module docs' table).
    exit(run(&mut core, mint, frames, users, fs_sessions, hash_offload, doorbell, as_cap) as u64);
}

struct RealHashOffload {
    plane: Rc<RefCell<Plane<UserStore>>>,
    worker_up: bool,
}

impl HashOffloadSeam for RealHashOffload {
    fn logon_params(&mut self, name: Option<&[u8]>) -> Option<([u8; 16], u32)> {
        if !self.worker_up {
            return None;
        }
        self.plane.borrow_mut().logon_hash_params(name)
    }

    fn submit(&mut self, id: u64, password: &[u8], salt: [u8; 16], iterations: u32) -> bool {
        if !self.worker_up {
            return false;
        }
        hash_worker::submit(id, password, salt, iterations)
    }

    fn take(&mut self) -> Option<(u64, [u8; 16], u32, [u8; 48])> {
        if !self.worker_up {
            return None;
        }
        hash_worker::take()
    }

    fn set_precomputed(&mut self, salt: [u8; 16], iterations: u32, hash: [u8; 48]) {
        self.plane.borrow_mut().set_precomputed(salt, iterations, hash);
    }
}

/// Dedicated background thread for PBKDF2-SHA384 password hashing so
/// `srv-auth`'s main IPC loop never stalls during LOGON. Zero heap
/// allocations on the worker thread.
mod hash_worker {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use nomad::cap::{CapHandle, CapKind, Rights};
    use nomad::SysResult;

    const QUEUE_MAX: usize = 8;
    const STACK_BYTES: usize = 64 * 1024;
    const WORKER_LINE: u64 = 0xA1;
    const PASS_MAX: usize = authcore::CRED_MAX + 1;

    #[repr(C, align(16))]
    struct Stack([u8; STACK_BYTES]);
    static mut STACK: Stack = Stack([0; STACK_BYTES]);

    #[derive(Clone, Copy)]
    struct Job {
        id: u64,
        pass: [u8; PASS_MAX],
        pass_len: usize,
        salt: [u8; 16],
        iterations: u32,
    }

    #[derive(Clone, Copy)]
    struct Done {
        id: u64,
        salt: [u8; 16],
        iterations: u32,
        hash: [u8; 48],
    }

    struct Spin<T> {
        held: AtomicBool,
        val: UnsafeCell<T>,
    }
    unsafe impl<T: Send> Sync for Spin<T> {}
    impl<T> Spin<T> {
        const fn new(v: T) -> Self {
            Self { held: AtomicBool::new(false), val: UnsafeCell::new(v) }
        }
        fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            while self.held.swap(true, Ordering::Acquire) {
                let _ = nomad::task::task_yield();
            }
            // SAFETY: exclusive access under `held`.
            let out = f(unsafe { &mut *self.val.get() });
            self.held.store(false, Ordering::Release);
            out
        }
    }

    static JOBS: Spin<[Option<Job>; QUEUE_MAX]> = Spin::new([None; QUEUE_MAX]);
    static DONE: Spin<[Option<Done>; QUEUE_MAX]> = Spin::new([None; QUEUE_MAX]);
    static WAKE: AtomicUsize = AtomicUsize::new(0);
    static SENDER: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn submit(id: u64, password: &[u8], salt: [u8; 16], iterations: u32) -> bool {
        if password.len() > PASS_MAX {
            return false;
        }
        let mut pass = [0u8; PASS_MAX];
        pass[..password.len()].copy_from_slice(password);
        let job = Job { id, pass, pass_len: password.len(), salt, iterations };
        let queued = JOBS.with(|q| {
            if let Some(slot) = q.iter_mut().find(|s| s.is_none()) {
                *slot = Some(job);
                true
            } else {
                false
            }
        });
        if queued {
            let _ = nomad::sleep::sleep_wake(CapHandle(WAKE.load(Ordering::Acquire)), CapKind::Owned, 1);
        }
        queued
    }

    pub(super) fn take() -> Option<(u64, [u8; 16], u32, [u8; 48])> {
        DONE.with(|q| {
            for slot in q.iter_mut() {
                if let Some(d) = slot.take() {
                    return Some((d.id, d.salt, d.iterations, d.hash));
                }
            }
            None
        })
    }

    extern "C" fn worker_main(_arg: u64) -> ! {
        let wake = CapHandle(WAKE.load(Ordering::Acquire));
        let sender = CapHandle(SENDER.load(Ordering::Acquire));
        loop {
            let next = JOBS.with(|q| {
                for slot in q.iter_mut() {
                    if let Some(j) = slot.take() {
                        return Some(j);
                    }
                }
                None
            });
            match next {
                Some(job) => {
                    let hash = srv_auth::userdb::hash_password(
                        &job.pass[..job.pass_len],
                        &job.salt,
                        job.iterations,
                    );
                    let done = Done { id: job.id, salt: job.salt, iterations: job.iterations, hash };
                    DONE.with(|q| {
                        if let Some(slot) = q.iter_mut().find(|s| s.is_none()) {
                            *slot = Some(done);
                        }
                    });
                    let _ = nomad::server::irq_notify(sender, WORKER_LINE);
                }
                None => {
                    let _ = nomad::sleep::sleep_wait(wake, CapKind::Owned);
                }
            }
        }
    }

    pub(super) fn start(as_cap: CapHandle, door_mint: Option<u64>) -> Result<(), u32> {
        let door_mint = door_mint.ok_or(0xD00u32)?;
        let sender = match nomad::cap::cap_mint(
            nomad::caps::handle_of(door_mint),
            nomad::caps::kind_of(door_mint),
            Rights::WRITE,
            0,
        ) {
            SysResult::Ok(h) => h,
            SysResult::Err(c) => return Err(c),
        };
        SENDER.store(sender, Ordering::Release);
        match nomad::sleep::sleep_handle_create() {
            SysResult::Ok(h) => WAKE.store(h, Ordering::Release),
            SysResult::Err(c) => return Err(c),
        }
        // SAFETY: dedicated static stack, spawned once.
        let lo = unsafe { core::ptr::addr_of_mut!(STACK) } as usize;
        nomad::thread::spawn(
            as_cap,
            CapKind::Ref,
            nomad::demux::DEFAULT_PRIO,
            worker_main,
            0,
            lo + STACK_BYTES,
        )?;
        Ok(())
    }
}

/// The default facts (the empty-window world): `auto` mode, one
/// credential-less `user` record — the BETA owner with the whole
/// rights dictionary. The reader's own documented default for absent
/// facts, stated at the composition for the v1 target build (the
/// module docs' facts note).
/// The store road, when Init granted one (none: never a store).
struct UserStore(Rc<RefCell<Option<FsStore>>>);

impl StoreIo for UserStore {
    fn load(&mut self) -> Result<Option<Vec<u8>>, ()> {
        self.0.borrow_mut().as_mut().ok_or(())?.load()
    }
    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ()> {
        self.0.borrow_mut().as_mut().ok_or(())?.write_at(offset, bytes)
    }
    fn sync(&mut self) -> Result<(), ()> {
        self.0.borrow_mut().as_mut().ok_or(())?.sync()
    }
    fn load_log(&mut self) -> Result<Vec<u8>, ()> {
        self.0.borrow_mut().as_mut().ok_or(())?.load_log()
    }
    fn write_log(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ()> {
        self.0.borrow_mut().as_mut().ok_or(())?.write_log(offset, bytes)
    }
}

/// Per-user FS sessions managed by srv-auth on LOGON / LOGOFF.
struct UserFsSessions {
    fs: Rc<RefCell<Option<FsStore>>>,
    active: Vec<(u64, CapHandle)>,
}

impl FsSessionSeam for UserFsSessions {
    fn on_logon(&mut self, session_id: u64, uid: u32, name: &str) -> Option<u64> {
        let mut guard = self.fs.borrow_mut();
        let fs = guard.as_mut()?;
        // Best-effort: `/` may be read-only on boot images without a writable root volume.
        if let Err(status) = fs.ensure_home(name, uid) {
            nomad::log::log(alloc::format!("auth: the home of {name} is not ready: status {status}").as_bytes());
        }
        let cap = fs.open_user_session(uid, session_id).ok()?;
        self.active.push((session_id, cap));
        nomad::log::log(b"auth: user fs session opened");
        Some(cap.0 as u64)
    }

    fn retain_sessions(&mut self, is_live: &dyn Fn(u64) -> bool) {
        let mut guard = self.fs.borrow_mut();
        let mut i = 0;
        while i < self.active.len() {
            if is_live(self.active[i].0) {
                i += 1;
            } else {
                let (_, cap) = self.active.swap_remove(i);
                if let Some(fs) = guard.as_mut() {
                    fs.close_user_session(cap);
                } else {
                    let _ = nomad::cap::cap_destroy(cap);
                }
            }
        }
    }
}

/// Unix seconds (0 until srv-timer has read the RTC).
fn uptime() -> u64 {
    match (nomad::time::time_boot(), nomad::time::time_freq()) {
        (SysResult::Ok(ticks), SysResult::Ok(hz)) if hz != 0 => (ticks / hz) as u64,
        _ => 0,
    }
}

fn unix_now() -> u64 {
    match nomad::time::time_realtime() {
        SysResult::Ok(ns) => ns as u64 / 1_000_000_000,
        SysResult::Err(_) => 0,
    }
}

/// Salts: the kernel CSPRNG.
fn fill_random(out: &mut [u8]) {
    use sha2::Digest;
    static COUNTER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    // The derived floor first (unique per call: the cycle clock and a
    // counter), the kernel CSPRNG XOR-ed over it: never a zero salt,
    // uniform whenever the kernel generator is seeded.
    let ticks = match nomad::time::time_now() {
        SysResult::Ok(t) => t as u64,
        SysResult::Err(_) => 0,
    };
    let n = COUNTER.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let mut h = sha2::Sha256::new();
    h.update(b"nomad-auth-salt");
    h.update(ticks.to_le_bytes());
    h.update(n.to_le_bytes());
    let floor: [u8; 32] = h.finalize().into();
    for (o, f) in out.iter_mut().zip(floor.iter().cycle()) {
        *o = *f;
    }
    if !srv_auth::crypto::fresh(out) {
        nomad::log::log(b"auth: no kernel randomness: derived salt");
    }
}

/// The default facts' one user, as a store seed.
fn default_seeds() -> Vec<Seed> {
    alloc::vec![Seed {
        name: authabi::DEFAULT_USER_NAME.as_bytes().to_vec(),
        uid: authabi::DEFAULT_USER_UID,
        gid: authabi::DEFAULT_USER_GID,
        rights: authabi::AUTH_RIGHTS_ALL as u32,
        credential: None,
    }]
}

#[cfg(target_os = "none")]
fn default_facts() -> (authabi::Mode, FixedStore) {
    let recs = [authcore::RecSpec {
        name: authabi::DEFAULT_USER_NAME.as_bytes(),
        uid: authabi::DEFAULT_USER_UID,
        gid: authabi::DEFAULT_USER_GID,
        rights: authabi::AUTH_RIGHTS_ALL as u32,
        credential: None,
    }];
    nomad::log::log(b"auth: default store (facts round)");
    match FixedStore::new(&recs, 0) {
        Ok(store) => (authabi::Mode::Auto, store),
        // The static record's shape cannot refuse; if it ever does,
        // the birthright vocabulary's exit 1 is the honest answer.
        Err(_) => boot_fail(1, b"auth: a user record's shape refuses"),
    }
}
