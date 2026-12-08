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

// The server's heap (the disk/net servers' convention — the remote
// rounds' small Vecs: string2key's saltp, the CTS blocks). The
// credentials and the FSM stay fixed-array; only the crypto's
// transient buffers live here.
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
        // Bump: the heap's own convention (the net server's twin —
        // wholesale reclamation at process death).
    }
}

#[global_allocator]
static HEAP: Bump = Bump {
    offset: core::sync::atomic::AtomicUsize::new(0),
    arena: core::cell::UnsafeCell::new([0u8; HEAP_SIZE]),
};

use authcore::{AuthCore, CRED_MAX, FixedStore};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::SysResult;
use authabi::Source;
use srv_auth::boot::{cred_len, Sources};
use srv_auth::kdc::{KdcGate, KDC_PORT};
use srv_auth::netpool::{NetPool, NsClient, NsTransport};
use srv_auth::remote::{FallbackGate, RemoteGate};
use srv_auth::run::{run, FrameReadSeam, MintSeam};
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
        // One page, read-only, this server's own space.
        match nomad::mem::mem_map(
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
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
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
    let (mode, store) = match store_from_config(&tranche, as_cap) {
        Ok(facts) => facts,
        // The closed dictionary's refusal — an unknown `auth.mode`
        // word is the loader and the server disagreeing (exit 2, the
        // module docs' table).
        Err(srv_auth::vars::FactsError::Dictionary) => exit(2),
        Err(srv_auth::vars::FactsError::Map(_)) => boot_fail(3, b"auth: config map refused"),
        // An absent window is the documented default's own world (the
        // loader that ships no ROLE_CONFIG means the BETA owner's
        // local world — the composition's documented path).
        Err(srv_auth::vars::FactsError::NoWindow) => default_facts(),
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
    // The composition: the source's word picks the gate (the brief's
    // §2 table — the local store today, the AUTHR walk with its
    // degrade, the KDC worlds' two words).
    match remote.source {
        Source::Local => {
            let mut core = match AuthCore::new(store, mode, sources.as_slice()) {
                Ok(core) => core,
                Err(_) => boot_fail(1, b"auth: too many bundle sources"),
            };
            exit(run(&mut core, &mut mint, &mut frames, doorbell, as_cap) as u64);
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
                store,
                srv_auth::remote::degrade::AUTHR,
            );
            run_gate(gate, mode, &sources, &mut mint, &mut frames, doorbell, as_cap);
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
            run_gate(gate, mode, &sources, &mut mint, &mut frames, doorbell, as_cap);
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
            let gate = FallbackGate::new(kdc, store, srv_auth::remote::degrade::KDC);
            run_gate(gate, mode, &sources, &mut mint, &mut frames, doorbell, as_cap);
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
    doorbell: CapHandle,
    as_cap: CapHandle,
) -> ! {
    let mut core = match AuthCore::new(gate, mode, sources.as_slice()) {
        Ok(core) => core,
        Err(_) => boot_fail(1, b"auth: too many bundle sources"),
    };
    // The loop: the exit word is the supervisor's cue (4+ in the
    // module docs' table).
    exit(run(&mut core, mint, frames, doorbell, as_cap) as u64);
}

/// The default facts (the empty-window world): `auto` mode, one
/// credential-less `user` record — the BETA owner with the whole
/// rights dictionary. The reader's own documented default for absent
/// facts, stated at the composition for the v1 target build (the
/// module docs' facts note).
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
