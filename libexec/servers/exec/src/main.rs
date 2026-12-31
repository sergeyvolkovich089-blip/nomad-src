//! srv-exec's entry binary — the composition root (the nomad port,
//! the iter-14 loader split). The decisions live in the library (the
//! manifest parser, the plan, the pipeline, the dispatcher); this file
//! only parses the boot tranche, discovers the **gate's door** (the
//! tranche's `ROLE_SERVICE` entry under SRV.Perm's `pgsv` brand —
//! the `PM_OP_AUTHORIZE` consult's lane; absent, the compiled-in
//! local gate answers, loudly logged — the perm-less dev world), arms
//! the real launch seam on the nomad loader's discipline (the
//! srv-dev load stage's shape: the in-process load pipeline over the
//! caller's conveyed FS session and purse) and runs the loop.
//!
//! ## The birthright tranche
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the read/copy windows) |
//! | `ROLE_DOORBELL` | the service channel (the loop parks here) |
//! | `ROLE_POOL` | the memory pool (the heap-free server's transport frames) |
//! | `ROLE_GROUP` | the applications' group — the children's `AS_CREATE` authority |
//! | `ROLE_SERVICE`(`pgsv`) | SRV.Perm's door — the gate consult's lane |
//!
//! The heap: the digest chain (`sha2`/`digest`) links `alloc`, so
//! the loader keeps the srv-link era's pool-backed heap — pages drawn
//! from the birthright pool and mapped on demand, the pool's quota
//! the budget (everything else is the fixed-table world: the
//! registry, the loader discipline's records).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod images;

use alloc::rc::Rc;
use core::cell::UnsafeCell;

use permabi::VOID_CAP;
use permgate::{Admit, GateOracle, GateRequest, LocalGate, DEV_PUBKEY};
use sha2::{Digest, Sha256};

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::ipc;
use nomad::mem;
use nomad::task;
use nomad::tranche;
use nomad::loader::layout;
use nomad::SysResult;

use images::{Image, Lent};
use srv_exec::cache::{Cache, Digest as ImageDigest};
use srv_exec::launch::{rights, LaunchAuthority, LaunchSeam, LoadRefusal};
use srv_exec::registry::Apps;
use srv_exec::serve::ArgvStore;
use srv_exec::shim::{run, LoopWorld};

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

// ---------------------------------------------------------------------------
// The address-space territories (above the loader's fixed area and the
// server's own window arena — the dev server's placement discipline)
// ---------------------------------------------------------------------------

/// Where the per-launch session rings map (one 8 KiB ring per FS
/// session; the launches are strictly sequential, the spans are
/// permanent — pools have no free).
const SESSION_RING_BASE: u64 = 0x0000_6100_0000_0000;
/// The bounded image buffer and its one-page FS scratch mapping.
const IMAGE_SPAN_BASE: u64 = 0x0000_6200_0000_0000;
/// The segment copy window: one span at a time, mapped RW while the
/// bytes move (the loader's own window discipline).
const LOAD_COPY_WINDOW: u64 = 0x0000_6300_0000_0000;
/// The tranche bake's copy window: one page (map, write, unmap).
const TRANCHE_COPY_WINDOW: u64 = 0x0000_6400_0000_0000;
/// The birth blob's copy window (a span of its own, so that a bake and a
/// tranche bake never share a window mid-launch).
const ARGV_COPY_WINDOW: u64 = 0x0000_6600_0000_0000;
/// Manifest library pins page copy window (one page, mapped RO into the child).
const LIB_PINS_COPY_WINDOW: u64 = 0x0000_6900_0000_0000;


/// The largest image, 1 GiB: the size of its window. The buffer grows
/// with the reads, on the launcher's purse, so a program costs what it is
/// and the purse is the limit. (The desktop is 8 MiB, `clang` over 100.)
const LOAD_IMAGE_PAGES: usize = 1 << 18;
const IMAGE_SCRATCH: u64 = IMAGE_SPAN_BASE + (LOAD_IMAGE_PAGES * 4096) as u64;
const SIDECAR_SCRATCH: u64 = IMAGE_SCRATCH + fs::FS_DATA_MAX_PAGES * 4096;
/// The sidecar read's page budget (one sidecar is one page — the FS
/// transfer unit; the counting loop's backstop).
const SIDECAR_PAGES: usize = 8;

/// The channel object's tag in `CAP_INFO` (`NOMAD_KOBJ_CHANNEL` of
/// `nomad.h` — the kernel's kobject registry order).
const KOBJ_CHANNEL: u64 = 7;

/// A reference's kernel badge (`CAP_INFO`).
fn cap_badge(h: nomad::cap::CapHandle, k: CapKind) -> Option<u64> {
    let mut buf = [0u8; 32];
    match nomad::cap::cap_info(h, k, buf.as_mut_ptr() as usize, buf.len()) {
        SysResult::Ok(32) => Some(nomad::cap::parse_cap_info(&buf).badge),
        _ => None,
    }
}

/// The spawned app's scheduling priority (the carbon band — the
/// loader's own default for spawned servers, the dev batch's word).
const APP_PRIO: usize = 100;

/// The honest kernel-gap words — nomad has no counterpart for the old
/// syscall, the refusal is named and never a silent success (PORT.md's
/// gap table owns the fixes; the srv-dev transport's vocabulary).
pub mod gap {
    /// `SYS_KEEPER_SET`: the fault plane needs the demux worker (a
    /// channel word would be protocol damage for the loop).
    pub const KEEPER: u64 = 0x2005;
    /// `SYS_WATCH`: the death-notification plane needs the demux
    /// worker too.
    pub const WATCH: u64 = 0x2004;
    /// The tranche page did not fit the spawn's grants (the birthright
    /// budget).
    pub const TRANCHE: u64 = 0x2007;
    /// The birth blob's bake refused (the frame draw, the copy window,
    /// or the child map — the process round's own honest word).
    pub const ARGV: u64 = 0x2008;
}

// ---------------------------------------------------------------------------
// The pool-backed heap (the old PoolBump reshaped): the digest chain
// allocates, so the arena grows out of the birthright pool — pages
// drawn (`MEM_ALLOC`) and mapped (`MEM_MAP`) on demand, the pool's
// quota the budget. Single-threaded by the server's documented world
// (one run loop, no re-entrancy).
// ---------------------------------------------------------------------------

/// The heap: libmalloc (dlmalloc over `MEM_ANON`, 2026-12-08) — it
/// frees and reuses memory; the bump arena before it never freed, so a
/// long-lived server ran out after enough requests. Armed first thing
/// in `_start`, before any allocation.
#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

// ---------------------------------------------------------------------------
// The owned-cap oracle and the per-child books (the srv-dev transport's
// tables, verbatim in shape: single-threaded by construction)
// ---------------------------------------------------------------------------

// The owned-cap oracle that lived here (a registry of bare handle
// numbers) is gone: the kernel numbers its owned and reference tables
// independently, from 0, so a number never said which table it named.
// Every cap word carries its kind from birth (`nomad::caps`).

/// The child task table: the AS cap → the scheduling context the lift
/// created (the kill path's lever — nomad kills contexts, not spaces), and
/// what the child was given.
mod tasks {
    extern crate alloc;
    use alloc::vec::Vec;
    use core::cell::UnsafeCell;
    use nomad::cap::{CapHandle, CapKind};
    use nomad::tranche::Entry;
    use nomad::SysResult;

    use crate::images::Lent;

    /// Every live child's row (grows with the children; the old fixed
    /// 16 rows silently skipped the 17th live app, whose kill then could
    /// not stop its context).
    struct Table(UnsafeCell<(Vec<Row>, Vec<CapHandle>)>);

    /// A child: its space, the group its threads are in, its main
    /// thread's context once it has one.
    pub struct Row {
        space: u64,
        pub group: CapHandle,
        pub ctx: Option<u64>,
        /// What was put into its space, in order, until it starts: its boot
        /// tranche, by which it finds its caps.
        given: Vec<Entry>,
        /// The kept program it runs.
        lent: Option<Lent>,
    }

    // SAFETY: single-threaded (the run loop's world).
    unsafe impl Sync for Table {}

    static TABLE: Table = Table(UnsafeCell::new((Vec::new(), Vec::new())));

    fn rows() -> &'static mut Vec<Row> {
        // SAFETY: the single thread; no caller keeps the borrow.
        unsafe { &mut (*TABLE.0.get()).0 }
    }

    pub fn born(space: u64, group: CapHandle) {
        rows().push(Row { space, group, ctx: None, given: Vec::new(), lent: None });
    }

    fn of(space: u64) -> Option<&'static mut Row> {
        rows().iter_mut().find(|r| r.space == space)
    }

    pub fn record(space: u64, ctx: u64) {
        if let Some(row) = of(space) {
            row.ctx = Some(ctx);
        }
    }

    pub fn gave(space: u64, entry: Entry) {
        if let Some(row) = of(space) {
            row.given.push(entry);
        }
    }

    /// Takes the child's tranche; the child is about to start.
    pub fn given(space: u64) -> Vec<Entry> {
        of(space).map(|row| core::mem::take(&mut row.given)).unwrap_or_default()
    }

    /// Drops the task's row (the caller destroys the context's cap and
    /// buries the group).
    pub fn forget(space: u64) -> Option<Row> {
        let t = rows();
        let at = t.iter().position(|r| r.space == space)?;
        Some(t.swap_remove(at))
    }

    pub fn runs(space: u64, lent: Lent) {
        if let Some(row) = of(space) {
            row.lent = Some(lent);
        }
    }

    pub fn lent_to(space: u64) -> Option<Lent> {
        of(space)?.lent.clone()
    }

    pub fn ctx_of(space: u64) -> Option<u64> {
        of(space)?.ctx
    }

    pub fn group_of(space: u64) -> Option<CapHandle> {
        of(space).map(|r| r.group)
    }

    /// A killed thread runs on to its next safe point, and the kernel
    /// lets a group go only when it is empty. Nobody waits for that: the
    /// groups left over go with a later birth or death.
    pub fn bury(group: Option<CapHandle>) {
        // SAFETY: as in `rows`.
        let graves = unsafe { &mut (*TABLE.0.get()).1 };
        graves.extend(group);
        graves.retain(|g| {
            matches!(
                nomad::task_group::task_group_destroy(*g, CapKind::Owned),
                SysResult::Err(nomad::abi::code::TASK_GROUP_NOT_EMPTY)
            )
        });
    }
}


// ---------------------------------------------------------------------------
// The real launch seam (nomad syscalls; runs only on the target)
// ---------------------------------------------------------------------------

/// The real launch seam: the libnomad syscalls for the kernel effects,
/// the nomad loader's discipline for the suspended load (the srv-dev
/// load stage's shape), armed per request with the caller's conveyed
/// FS session cap and purse (`armed` — the reads and the frames bill
/// the session, never the manager).
pub struct RealSeam {
    /// The manager's own AS cap (the tranche's `ROLE_SELF_AS` — a
    /// conveyed reference): the self-mint branch's identity test and
    /// the mapping-kind oracle for our own windows.
    as_cap: u64,
    /// The applications' group (the tranche's `ROLE_GROUP`) — the
    /// children's `AS_CREATE` authority; `0` = not granted, the load
    /// refuses by name. init sets its limits on the parent group.
    group: u64,
    /// The armed request (the per-launch conveyance — `armed` sets
    /// these; the launches are strictly sequential on the one loop).
    fs_cap: u64,
    tls_region: u64,
    purse: u64,
    /// The session rings' VA frontier (one 8 KiB ring per read
    /// session; bumped, permanent).
    ring_va: u64,
    /// The watch plane's **anchor** (v6): a private sync object the
    /// manager owns and never conveys; every ticket is a `TRANSFER`-only
    /// reference to it, so `CAP_SAME(ticket, anchor)` tells a genuine
    /// ticket from a forged channel under the same badge. `None` = no
    /// anchor (the kernel refused at boot): tickets refuse by name.
    anchor: Option<nomad::cap::CapHandle>,
    /// The connection to SRV.Auth (the users' rights), kept open.
    auth_notify: u64,
    auth_watched: bool,
    auth: Option<nomad::session::ClientSession>,
    /// v11: the pipe windows in use (bit per slot of PIPE_VA_BASE).
    pipe_slots: [u64; permabi::PM_PIPES_MAX / 64],
    /// v13: the manager's own sender at SRV.Net, badged `ntpm` (the
    /// holder words); minted at boot from the unbadged door. 0 — none.
    net_manager: u64,
    /// The manager's own sender at SRV.Auth, badged `aupm` (its users'
    /// rights queries); minted at boot from the unbadged door. 0 — use
    /// the door as conveyed.
    auth_self: u64,
    /// The file server's own door: only its word about a file's content is
    /// taken ([`Self::image`]). 0 — none, every program is read anew.
    fs_door: u64,
    /// The programs kept between launches.
    images: Cache<Image>,
}

impl RealSeam {
    /// Composes with the birthright authorities.
    pub fn new(as_cap: u64, group: u64) -> Self {
        Self {
            as_cap,
            group,
            fs_cap: VOID_CAP,
            tls_region: nomad::tls::MAIN_REGION_VA,
            purse: VOID_CAP,
            ring_va: SESSION_RING_BASE,
            auth: None,
            auth_notify: 0,
            auth_watched: false,
            pipe_slots: [0; permabi::PM_PIPES_MAX / 64],
            net_manager: 0,
            auth_self: 0,
            fs_door: 0,
            images: Cache::new(free_pages()),
            anchor: match nomad::sleep::sleep_handle_create() {
                SysResult::Ok(h) => Some(nomad::cap::CapHandle(h)),
                SysResult::Err(_) => {
                    nomad::log::log(b"exec: no watch anchor (tickets refuse)");
                    None
                }
            },
        }
    }

    /// `CAP_MINT_INTO` with the owned-kind oracle for the source (the
    /// child's AS cap is ours — `AS_CREATE` handed it to us).
    fn mint_into(
        &self,
        child: u64,
        src: u64,
        rights: Rights,
        badge: u64,
    ) -> Result<u64, u64> {
        let src_kind = nomad::caps::kind_of(src);
        match nomad::cap::cap_mint_into(
            nomad::caps::handle_of(child as u64),
            CapKind::Owned,
            nomad::caps::handle_of(src as u64),
            src_kind,
            rights,
            badge as usize,
        ) {
            SysResult::Ok(h) => Ok(h as u64),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    /// The seam's mint-rights word → the nomad rights set (the srv-dev
    /// transport's mapping).
    fn mint_rights(&self, word: u64, src: u64, receiver: u64) -> Rights {
        if src == receiver {
            // The child's own AS cap: the loader's `ROLE_SELF_AS`
            // discipline (MAP — the window manager's authority).
            return Rights::MAP;
        }
        match word {
            // A pool's kernel type set is ALLOC|MINT|TRANSFER (no SHARE):
            // the fund draws, and may be handed on.
            rights::DELEGATE => Rights::ALLOC.union(Rights::TRANSFER).union(Rights::MINT),
            // FULL (0): the whole-authority mint (the launcher's
            // proc-cap view) — the use rights the source actually holds
            // (an AS cap has no READ/WRITE, a frame has no CAPS), never
            // a fixed set the kernel would refuse for the type.
            _ => {
                let want = Rights::READ.union(Rights::WRITE).union(Rights::MAP);
                match nomad::caps::Cap::from_word(src).rights() {
                    Some(held) => Rights(held.0 & want.0),
                    None => want,
                }
            }
        }
    }

    /// One register word per (opcode, handle) on the FS session `source`,
    /// each naming the session cloned from it as `target`; the first
    /// refusal ends the walk.
    fn fs_hand(&mut self, source: u64, target: u64, words: impl Iterator<Item = (u64, u64)>) -> Result<(), u64> {
        let mut conn = ReadConn::open(source, self.as_cap, self.ring_va + 0x2000).ok_or(0x1F2u64)?;
        let void = CapHandle(VOID_CAP as usize);
        for (opcode, handle) in words {
            let mut msg = nomad::MsgRegs::ZEROED;
            msg.r[1] = opcode;
            msg.r[2] = 1;
            msg.r[3] = handle;
            msg.r[4] = target;
            let mut reply_caps = [void; 4];
            conn.get().call(&mut msg, &[void; 4], &mut reply_caps).map_err(|_| 0x1F3u64)?;
            let reply = fs::Reply::decode(
                &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
                &reply_caps.map(|c| c.0 as u64),
            );
            if reply.window_cap != VOID_CAP {
                let _ = nomad::cap::cap_destroy(CapHandle(reply.window_cap as usize));
            }
            if reply.status != fs::FS_OK {
                return Err(reply.status);
            }
        }
        Ok(())
    }

    fn clone_fs(&mut self, fs_cap: u64, handles: u32, flags: u64) -> Result<(u64, u64), u64> {
        let mut conn = ReadConn::open(fs_cap, self.as_cap, self.ring_va + 0x2000).ok_or(0x1F2u64)?;
        let void = CapHandle(VOID_CAP as usize);
        let mut msg = nomad::MsgRegs::ZEROED;
        msg.r[1] = fs::FS_OP_CLONE_SESSION;
        msg.r[2] = 1;
        // The handle word: the clone's quota (0 = the launcher's own).
        msg.r[3] = u64::from(handles);
        msg.r[4] = flags;
        let mut reply_caps = [void; 4];
        conn.get()
            .call(&mut msg, &[void; 4], &mut reply_caps)
            .map_err(|_| 0x1F3u64)?;
        let reply = fs::Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
            &reply_caps.map(|c| c.0 as u64),
        );
        if reply.status != fs::FS_OK || reply.window_cap == VOID_CAP {
            if reply.window_cap != VOID_CAP {
                let _ = nomad::cap::cap_destroy(CapHandle(reply.window_cap as usize));
            }
            return Err(reply.status);
        }
        Ok((reply.window_cap, reply.result0))
    }

    fn bake_tranche(&self, proc: u64, entries: &[tranche::Entry]) -> Result<(), u64> {
        let mut page = [0u8; 4096];
        tranche::encode(&mut page, entries).ok_or(gap::TRANCHE)?;
        self.bake_into_child(
            nomad::caps::handle_of(proc), TRANCHE_COPY_WINDOW,
            layout::TRANCHE_VA, 4096, Rights::READ, &|dst| dst.copy_from_slice(&page),
        )
    }

    fn create_context(&self, proc: u64) -> Result<CapHandle, u64> {
        let child = nomad::caps::handle_of(proc);
        let tcb = match task::task_create(child, CapKind::Owned) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(code) => return Err(code as u64),
        };
        let created = task::task_ctx_create(tcb, CapKind::Owned, APP_PRIO);
        let released = nomad::cap::cap_destroy_owned(tcb);
        match created {
            SysResult::Ok(h) => {
                tasks::record(proc, h as u64);
                match released {
                    SysResult::Ok(_) => Ok(CapHandle(h)),
                    SysResult::Err(code) => Err(code as u64),
                }
            }
            SysResult::Err(code) => Err(code as u64),
        }
    }

    /// One page mapped into the manager's own space (the tranche bake's
    /// copy window) — map, write, unmap.
    /// One data page into the child at `child_va` (`rights`): an
    /// anonymous window in our own space, `write` fills it, `MEM_MOVE`
    /// hands it over (no cap stays behind — the page is the child's).
    fn bake_into_child(
        &self,
        child: CapHandle,
        window: u64,
        child_va: u64,
        len: usize,
        rights: Rights,
        write: &dyn Fn(&mut [u8]),
    ) -> Result<(), u64> {
        nomad::loader::anon_install(
            (nomad::window::pool(), CapKind::Ref),
            (nomad::caps::handle_of(self.as_cap as u64), CapKind::Ref),
            (child, CapKind::Owned),
            window as usize,
            child_va as usize,
            len,
            rights,
            &mut |dst| write(dst),
        )
        .map_err(|c| c as u64)
    }
}

/// The ring of the connection to SRV.Auth (above the gate's window).
const AUTH_RING_BASE: u64 = 0x0000_6A00_0000_0000;

/// v11: the pipe pages, one 32 KiB window per slot (PM_PIPES_MAX).
const PIPE_VA_BASE: u64 = 0x0000_6B00_0000_0000;
const PIPE_SPAN: u64 = 4096 << pipeabi::PIPE_RING_ORDER;

impl RealSeam {
    /// One round trip on an open session: the reply's words.
    fn ask(session: &mut nomad::session::ClientSession, data: [u64; 4]) -> Option<[u64; 4]> {
        let void = CapHandle(VOID_CAP as usize);
        let mut msg = nomad::MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&data);
        let mut reply_caps = [void; 4];
        session.call(&mut msg, &[void; 4], &mut reply_caps).ok()?;
        for cap in reply_caps.iter().filter(|c| c.0 as u64 != VOID_CAP) {
            let _ = nomad::cap::cap_destroy(*cap);
        }
        Some([msg.r[1], msg.r[2], msg.r[3], msg.r[4]])
    }

    fn watch_auth(&mut self, door: u64) -> Result<(), u64> {
        if self.auth_watched {
            return Ok(());
        }
        // Establish the auth connection before conveying the callback.
        self.ask_auth(door, [authabi::AUTH_OP_SESSION_LIVE, 1, 0, 0]).ok_or(0x1F3u64)?;
        let source = self.auth_notify;
        let SysResult::Ok(sender) = nomad::cap::cap_mint(nomad::caps::handle_of(source),
            nomad::caps::kind_of(source), Rights::WRITE.union(Rights::TRANSFER),
            srv_exec::shim::AUTH_BADGE as usize) else { return Err(0x1F3) };
        let void = CapHandle(VOID_CAP as usize);
        let mut msg = nomad::MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&[authabi::users::USERS_OP_WATCH, 1, srv_exec::shim::AUTH_WAKE, 0]);
        let mut caps = [void; 4];
        self.auth.as_mut().ok_or(0x1F3u64)?.call(&mut msg, &[CapHandle(sender), void, void, void], &mut caps)
            .map_err(|_| 0x1F3u64)?;
        if msg.r[2] != authabi::users::USERS_OK { return Err(msg.r[2]); }
        self.auth_watched = true;
        Ok(())
    }

    fn ask_auth(&mut self, door: u64, data: [u64; 4]) -> Option<[u64; 4]> {
        let door = if self.auth_self != 0 { self.auth_self } else { door };
        // A dead connection (SRV.Auth restarted) is opened once more.
        for _ in 0..2 {
            if self.auth.is_none() {
                self.auth = nomad::session::ClientSession::connect_conveyed(
                    nomad::caps::handle_of(door),
                    nomad::caps::kind_of(door),
                    nomad::window::pool(),
                    nomad::caps::handle_of(self.as_cap),
                    AUTH_RING_BASE as usize,
                )
                .ok();
            }
            if let Some(answer) = Self::ask(self.auth.as_mut()?, data) {
                return Some(answer);
            }
            self.auth_watched = false;
            if let Some(dead) = self.auth.take() {
                dead.disconnect(nomad::caps::handle_of(self.as_cap), nomad::caps::kind_of(self.as_cap));
            }
        }
        None
    }
}

/// v11: the pipes the manager owns — a frame from its own pool mapped
/// into its own space, two channels; references go to the holders.
impl srv_exec::memfds::MemfdSeam for RealSeam {
    fn memfd_alloc(&mut self, pool: u64, order: u32) -> Result<u64, u64> {
        match mem::mem_alloc_kind(nomad::caps::handle_of(pool), nomad::caps::kind_of(pool), order as usize) {
            SysResult::Ok(h) => Ok(nomad::caps::owned_word(h)),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn memfd_free(&mut self, frame: u64) {
        let _ = nomad::cap::cap_destroy_owned(nomad::caps::handle_of(frame));
    }

    fn memfd_map(&mut self, proc: u64, frame: u64, first: u64, pages: u64, va: u64, write: bool) -> Result<(), u64> {
        let rights = if write { Rights::READ.union(Rights::WRITE) } else { Rights::READ };
        match mem::mem_map_range(
            nomad::caps::handle_of(frame),
            CapKind::Owned,
            nomad::caps::handle_of(proc),
            nomad::caps::kind_of(proc),
            va as usize,
            rights,
            first as usize,
            pages as usize,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }
}

impl srv_exec::pipes::PipeSeam for RealSeam {
    fn pipe_alloc(&mut self) -> Result<srv_exec::pipes::PipeObjs, u64> {
        let slot = (0..permabi::PM_PIPES_MAX)
            .find(|i| self.pipe_slots[i / 64] & (1 << (i % 64)) == 0)
            .ok_or(permabi::PM_E_TABLE_FULL)?;
        let va = PIPE_VA_BASE + slot as u64 * PIPE_SPAN;
        let frame = match mem::mem_alloc_kind(nomad::window::pool(), CapKind::Ref, pipeabi::PIPE_RING_ORDER) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(c) => return Err(c as u64),
        };
        let me = nomad::caps::handle_of(self.as_cap);
        if let SysResult::Err(c) =
            mem::mem_map(frame, CapKind::Owned, me, CapKind::Ref, va as usize, Rights::READ.union(Rights::WRITE))
        {
            let _ = nomad::cap::cap_destroy_owned(frame);
            return Err(c as u64);
        }
        let channel = || match ipc::ipc_channel_create(2) {
            SysResult::Ok(h) => Ok(CapHandle(h)),
            SysResult::Err(c) => Err(c as u64),
        };
        let undo = |chans: &[CapHandle]| {
            for c in chans {
                let _ = nomad::cap::cap_destroy_owned(*c);
            }
            let _ = mem::mem_unmap_kind(me, CapKind::Ref, va as usize, PIPE_SPAN as usize);
            let _ = nomad::cap::cap_destroy_owned(frame);
        };
        let data = channel().inspect_err(|_| undo(&[]))?;
        let room = channel().inspect_err(|_| undo(&[data]))?;
        self.pipe_slots[slot / 64] |= 1 << (slot % 64);
        Ok(srv_exec::pipes::PipeObjs {
            frame: nomad::caps::owned_word(frame.0),
            data: nomad::caps::owned_word(data.0),
            room: nomad::caps::owned_word(room.0),
            va: va as usize,
            len: PIPE_SPAN as usize,
        })
    }

    fn pipe_free(&mut self, objs: &srv_exec::pipes::PipeObjs) {
        let me = nomad::caps::handle_of(self.as_cap);
        let _ = mem::mem_unmap_kind(me, CapKind::Ref, objs.va, objs.len);
        // CLOSE is sent while the final holder may still have its three
        // references mapped; destroying an owned cap with live references
        // returns CAP_HAS_REFERENCES. At this point no holder remains, so
        // revoke the pipe's grants before dropping the owned objects.
        for cap in [objs.data, objs.room, objs.frame] {
            let h = nomad::caps::handle_of(cap);
            let _ = nomad::cap::cap_revoke(h);
            let _ = nomad::cap::cap_destroy_owned(h);
        }
        let slot = ((objs.va as u64 - PIPE_VA_BASE) / PIPE_SPAN) as usize;
        if slot < permabi::PM_PIPES_MAX {
            self.pipe_slots[slot / 64] &= !(1 << (slot % 64));
        }
    }

    fn pipe_give(&mut self, proc: u64, src: u64, cap: srv_exec::pipes::PipeCap) -> Result<u64, u64> {
        let rights = match cap {
            srv_exec::pipes::PipeCap::Frame => Rights::READ.union(Rights::WRITE).union(Rights::MAP),
            _ => Rights::READ.union(Rights::WRITE),
        };
        self.mint_into(proc, src, rights, 0)
    }

    fn pipe_ring(&mut self, channel: u64, word: u64) {
        let _ = ipc::ipc_try_send(nomad::caps::handle_of(channel), CapKind::Owned, word as usize);
    }
}

impl LaunchSeam for RealSeam {
    fn pipe_seam(&mut self) -> Option<&mut dyn srv_exec::pipes::PipeSeam> {
        Some(self)
    }

    fn memfd_seam(&mut self) -> Option<&mut dyn srv_exec::memfds::MemfdSeam> {
        Some(self)
    }

    fn fd_cap_grant(&mut self, receiver: u64, grant: &srv_exec::launch::FdGrant) -> Result<(), u64> {
        let rights = match grant.kind {
            srv_exec::launch::FdCapKind::Frame => Rights::READ.union(Rights::WRITE).union(Rights::MAP),
            srv_exec::launch::FdCapKind::Channel => Rights::READ.union(Rights::WRITE),
        };
        let handle = self.mint_into(receiver, grant.src, rights, 0)?;
        tasks::gave(receiver, tranche::Entry { kind: pipeabi::PIPE_ROLE_FD_CAP, handle, badge: grant.badge, aux: grant.aux });
        Ok(())
    }

    fn session_programs_stopped(&mut self, count: usize) {
        nomad::log::log(alloc::format!("exec: logoff stopped {count}").as_bytes());
    }

    fn session_ended(&mut self, door: u64, id: u64) -> bool {
        matches!(self.ask_auth(door, [authabi::AUTH_OP_SESSION_LIVE, 1, id, 0]),
                 Some([1, authabi::AUTH_E_NO_SESSION, _, _]))
    }

    fn user_rights(&mut self, fs_cap: u64, auth_door: u64) -> Result<Option<(u64, u64)>, u64> {
        let [_, status, id, _] = {
            let mut conn = ReadConn::open(fs_cap, self.as_cap, self.ring_va + 0x2000).ok_or(0x1F2u64)?;
            Self::ask(conn.get(), [fs::FS_OP_SESSION_USER, 1, 1, 0]).ok_or(0x1F3u64)?
        };
        if status != fs::FS_OK {
            return Err(status);
        }
        if id == 0 {
            return Ok(None);
        }
        if auth_door == 0 {
            nomad::log::log(b"exec: a user's launch and no srv-auth door (refused)");
            return Err(authabi::AUTH_E_NO_SESSION);
        }
        self.watch_auth(auth_door)?;
        match self.ask_auth(auth_door, [authabi::AUTH_OP_SESSION_LIVE, 1, id, 0]) {
            Some([1, authabi::AUTH_OK, rights, _]) => Ok(Some((rights, id))),
            Some([_, status, ..]) => {
                nomad::log::log(b"exec: the user has no open session (refused)");
                Err(status)
            }
            None => {
                nomad::log::log(b"exec: srv-auth does not answer (refused)");
                Err(0x1F3)
            }
        }
    }

    fn armed(&mut self, fs_cap: u64, purse: u64) {
        self.fs_cap = fs_cap;
        self.purse = purse;
    }

    fn read_file(&mut self, handle: u64, out: &mut [u8]) -> Result<usize, u64> {
        // A connection of the caller's FS identity for this read (its
        // own ring — never the caller's), closed when the read ends:
        // the launches are strictly sequential, so one span serves the
        // file reads and the next one the image (which lives on with
        // the load's page asks).
        let mut conn = ReadConn::open(self.fs_cap, self.as_cap, self.ring_va + 0x2000).ok_or(0x1F1u64)?;
        let session = conn.get();
        let void = CapHandle(nomad::wire::VOID_CAP as usize);
        let mut tag = 0u64;
        let mut offset = 0u64;
        let mut stored = 0usize;
        let mut total = 0usize;
        for _ in 0..SIDECAR_PAGES {
            // The purse page: drawn, mapped into our space — the FS's
            // fill target and our read-back buffer in one.
            let mapping = ImageMapping::new(self, SIDECAR_SCRATCH, 0).map_err(|_| 0x1F2u64)?;
            let (frame, va) = (mapping.frame, SIDECAR_SCRATCH);
            // The conveyed cap: a minted transferable reference (an
            // owned handle cannot ride the channel itself), moved to
            // the FS by the train.
            let ride = match nomad::cap::cap_mint(
                frame,
                CapKind::Owned,
                Rights::READ
                    .union(Rights::WRITE)
                    .union(Rights::MAP)
                    .union(Rights::TRANSFER),
                0,
            ) {
                SysResult::Ok(h) => CapHandle(h),
                SysResult::Err(_) => return Err(0x1F2),
            };
            tag = tag.wrapping_add(1);
            let mut msg = nomad::MsgRegs::ZEROED;
            msg.r[1] = fs::FS_OP_READ;
            msg.r[2] = tag;
            msg.r[3] = handle;
            msg.r[4] = offset;
            let train = [ride, void, void, void];
            let mut reply_caps = [void; 4];
            session
                .call(&mut msg, &train, &mut reply_caps)
                .map_err(|_| 0x1F1u64)?;
            let reply = fs::Reply::decode(
                &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
                &[
                    reply_caps[0].0 as u64,
                    reply_caps[1].0 as u64,
                    reply_caps[2].0 as u64,
                    reply_caps[3].0 as u64,
                ],
            );
            if reply.tag != tag {
                return Err(0x1F1);
            }
            match reply.status {
                fs::FS_OK => {}
                fs::FS_E_NOT_FOUND => return Err(0x1F3),
                fs::FS_E_BAD_HANDLE => return Err(0x1F4),
                _ => return Err(0x1F1),
            }
            let n = reply.result0;
            if n > fs::FS_PAGE_SIZE {
                return Err(0x1F1);
            }
            if reply.window_cap != VOID_CAP {
                copy_fs_window(self.as_cap, reply.window_cap, va, n).map_err(|_| 0x1F1u64)?;
            }
            // SAFETY: the window covers exactly the page the FS filled.
            let page =
                unsafe { core::slice::from_raw_parts(va as *const u8, n as usize) };
            let room = out.len().saturating_sub(stored);
            let take = page.len().min(room);
            out[stored..stored + take].copy_from_slice(&page[..take]);
            stored += take;
            total += n as usize;
            offset += n;
            if n < fs::FS_PAGE_SIZE {
                // The short read: EOF. The sidecar is one page — the
                // whole file; the answer is the whole byte length,
                // truncated at the caller's budget (a longer file
                // truncates — the caller's budget is the sidecar
                // page).
                return Ok(total.min(out.len()));
            }
        }
        // A file longer than the counting budget: the truncation
        // contract's backstop (the sidecar's own budget is one page).
        Ok(out.len())
    }

    fn read_fork(&mut self, handle: u64, name: &str, out: &mut [u8]) -> Result<usize, u64> {
        // XGET: the name NUL rides the frame in, the value comes back in
        // the same frame (the FS writes it through its own mapping).
        if name.len() + 1 > fs::FS_PAGE_SIZE as usize {
            return Err(0x1F1);
        }
        let mut conn = ReadConn::open(self.fs_cap, self.as_cap, self.ring_va + 0x2000).ok_or(0x1F1u64)?;
        let session = conn.get();
        let void = CapHandle(nomad::wire::VOID_CAP as usize);
        let mapping = ImageMapping::new(self, SIDECAR_SCRATCH, 0).map_err(|_| 0x1F2u64)?;
        let va = SIDECAR_SCRATCH;
        // SAFETY: the page is freshly mapped RW and ours alone.
        let page = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, fs::FS_PAGE_SIZE as usize) };
        page[..name.len()].copy_from_slice(name.as_bytes());
        page[name.len()] = 0;
        let ride = match nomad::cap::cap_mint(
            mapping.frame,
            CapKind::Owned,
            Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return Err(0x1F2),
        };
        let mut msg = nomad::MsgRegs::ZEROED;
        msg.r[1] = fs::FS_OP_XGET;
        msg.r[2] = 1;
        msg.r[3] = handle;
        msg.r[4] = 0;
        let train = [ride, void, void, void];
        let mut reply_caps = [void; 4];
        session.call(&mut msg, &train, &mut reply_caps).map_err(|_| 0x1F1u64)?;
        let reply = fs::Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
            &[
                reply_caps[0].0 as u64,
                reply_caps[1].0 as u64,
                reply_caps[2].0 as u64,
                reply_caps[3].0 as u64,
            ],
        );
        if reply.tag != 1 {
            return Err(0x1F1);
        }
        match reply.status {
            fs::FS_OK => {}
            fs::FS_E_NOATTR | fs::FS_E_NOT_FOUND => return Err(0x1F3),
            fs::FS_E_BAD_HANDLE => return Err(0x1F4),
            _ => return Err(0x1F1),
        }
        let n = reply.result0 as usize;
        if n > page.len() {
            return Err(0x1F1);
        }
        let take = n.min(out.len());
        out[..take].copy_from_slice(&page[..take]);
        drop(mapping);
        Ok(take)
    }

    fn endpoint_create(&mut self, _brand: u64) -> Result<u64, u64> {
        // The app's service channel. A channel carries no brand — the
        // brand is the badge of the senders minted from it (the
        // app's own doorbell grant carries `APP_SERVICE_BRAND`, the
        // claimers' caps their own identities); the manager keeps the
        // owned receiver (the mint source — the old "keeps the
        // endpoint" role).
        match ipc::ipc_channel_create(16) {
            SysResult::Ok(h) => {
                Ok(nomad::caps::owned_word(h))
            }
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn cap_mint(&mut self, receiver: u64, src: u64, rights_word: u64) -> Result<u64, u64> {
        let set = self.mint_rights(rights_word, src, receiver);
        if receiver == 0 {
            // The launcher's own view (the old "mint into own space"):
            // the reply's cap train conveys it to the session owner.
            let kind = nomad::caps::kind_of(src);
            // TRANSFER: minted to ride the reply, which moves it
            // (`Reply::Transfer` — a copy would demand MINT).
            return match nomad::cap::cap_mint(nomad::caps::handle_of(src as u64), kind, set.union(Rights::TRANSFER), 0) {
                SysResult::Ok(h) => Ok(h as u64),
                SysResult::Err(c) => Err(c as u64),
            };
        }
        // The child's endowment: mint into its fresh table, logged for
        // the tranche bake (the role by the pipeline's shape).
        let handle = self.mint_into(receiver, src, set, 0)?;
        let role = if src == receiver {
            tranche::ROLE_SELF_AS
        } else if rights_word == rights::DELEGATE {
            tranche::ROLE_POOL
        } else {
            tranche::ROLE_MMIO
        };
        tasks::gave(receiver, tranche::Entry { kind: role, handle, badge: 0, aux: 0 });
        Ok(handle)
    }

    fn endpoint_grant(&mut self, receiver: u64, conveyed: u64, brand: u64) -> Result<u64, u64> {
        // Two shapes share the verb (the owned-kind oracle decides):
        // * our own channel (the app's service doorbell — `endpoint_create`'s
        //   receiver, which we own): the child gets the READ-narrowed
        //   receiver reference (the loader's `ROLE_DOORBELL` discipline
        //   — the app parks on it), badged with its service identity;
        // * a conveyed sender (the session's service cap): the child
        //   gets a WRITE|TRANSFER sender derivation under the
        //   service's own word brand (the ceiling — a derivation of
        //   the session's cap, never more), the `ROLE_SERVICE` grant.
        if nomad::caps::Cap::from_word(conveyed).is_owned() {
            let handle = self.mint_into(receiver, conveyed, Rights::READ, brand)?;
            tasks::gave(receiver, tranche::Entry { kind: tranche::ROLE_DOORBELL, handle, badge: brand, aux: 0 });
            return Ok(handle);
        }
        let handle = self.mint_into(
            receiver,
            conveyed,
            Rights::WRITE.union(Rights::TRANSFER),
            brand,
        )?;
        tasks::gave(receiver, tranche::Entry { kind: tranche::ROLE_SERVICE, handle, badge: brand, aux: 0 });
        Ok(handle)
    }

    fn manager_grant(&mut self, receiver: u64, sender: u64, pid: u64) -> Result<u64, u64> {
        let handle = self.mint_into(receiver, sender, Rights::WRITE, pid)?;
        tasks::gave(receiver, tranche::Entry { kind: tranche::ROLE_SERVICE, handle, badge: permabi::PM_SERVICE_BRAND, aux: 0 });
        Ok(handle)
    }

    fn console_grant(&mut self, receiver: u64, sender: u64, role: u64) -> Result<(), u64> {
        let cap = nomad::caps::Cap::from_word(sender);
        let mut words = [0u64; 4];
        let status = nomad::cap::cap_info(
            cap.handle(), CapKind::Ref, words.as_mut_ptr() as usize, core::mem::size_of_val(&words),
        );
        if status.err().is_some() || words[0] != KOBJ_CHANNEL || words[2] == 0 {
            return Err(0);
        }
        // A terminal is shared by the processes of its session (ROADMAP
        // Г3): the child may hand it on (TRANSFER) and keep its own copy
        // while doing so (MINT) — as far as the sender it came from
        // allowed. WRITE is the session's one need.
        let passable = Rights((words[1] as u32) & (Rights::TRANSFER.0 | Rights::MINT.0));
        let handle = self.mint_into(receiver, sender, Rights::WRITE.union(passable), words[2])?;
        tasks::gave(receiver, tranche::Entry { kind: role, handle, badge: words[2], aux: 0 });
        Ok(())
    }

    fn desk_sender_grant(&mut self, receiver: u64, door: u64, brand: u64) -> Result<u64, u64> {
        let handle = self.mint_into(receiver, door, Rights::WRITE.union(Rights::TRANSFER), brand)?;
        tasks::gave(receiver, tranche::Entry { kind: tranche::ROLE_SERVICE, handle, badge: brand, aux: 0 });
        Ok(handle)
    }

    fn desk_service_grant(&mut self, receiver: u64, sender: u64) -> Result<(), u64> {
        let badge = self.sink_badge(sender).filter(|badge| *badge != 0).ok_or(0u64)?;
        let handle = self.mint_into(receiver, sender, Rights::WRITE, badge)?;
        // The high half of the badge tells one desktop's door from the login
        // screen's; the program looks its services up by the brand.
        tasks::gave(receiver, tranche::Entry { kind: tranche::ROLE_SERVICE, handle, badge: badge & 0xFFFF_FFFF, aux: 0 });
        Ok(())
    }

    fn keeper_set(&mut self, _proc: u64, _start_cap: u64) -> Result<(), u64> {
        // KERNEL GAP (PORT.md — the fault plane): the old keeper
        // designation has no nomad lift before the child's context
        // exists, and the fault delivery needs the demux worker (a
        // second context forwarding fault words — its raw channel
        // words would be protocol damage for the shared loop). The
        // refusal is named; the composition arms no self-keeper, so
        // the launch path never asks (the apps run un-kept: their
        // first fault is the kernel's own kill, the supervisor's
        // watch — init's world).
        Err(gap::KEEPER)
    }

    fn watch_ctx(&mut self, proc: u64, ep: u64, badge: u64) -> Result<(), u64> {
        // W1's order fix, landed: the bind rides the CTX the lift
        // created (`tasks::ctx_of` — the ctx records at the lift),
        // badged with the caller's word — the pid (the death word
        // arrives pre-addressed, the reap keys on the badge) or the
        // pid | PM_DEATH_SUPPRESS (a respawn's relay-exit dies
        // quietly). The old pre-lift `watch` bound the AS handle
        // before the ctx existed and the kernel refused `BAD_CAP_TYPE`
        // under the `let _ =` — the watchless word; this is the word.
        let Some(ctx) = tasks::ctx_of(proc) else {
            return Err(gap::WATCH);
        };
        match nomad::task::task_exit_bind(
            nomad::caps::handle_of(ctx as u64),
            nomad::cap::CapKind::Owned,
            nomad::caps::handle_of(ep as u64),
            nomad::caps::kind_of(ep as u64),
            badge as usize,
        ) {
            nomad::SysResult::Ok(_) => Ok(()),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }

    fn argv_bake(&mut self, receiver: u64, blob: &[u8]) -> Result<(), u64> {
        // W2's bake: pages from the manager's own pool (the
        // conveyor is the manager's word, not the caller's purse),
        // the bytes through the copy window, the frame into the
        // child at the loader's ARGV_VA read-only, and the tranche
        // entry for the lift's bake — ROLE_ARGV, handle 0 (no cap:
        // pure data), badge = the byte length, aux = the VA. The
        // bytes are OPAQUE to the manager: argv\0\0envp\0\0fd-map
        // rows, the fork marker inside envp — the child's birth
        // parses and strips it (libposix's environ module's word).
        if blob.is_empty() || blob.len() > nomad::birth::MAX_BLOB {
            return Err(gap::ARGV);
        }
        let child = nomad::caps::handle_of(receiver as u64);
        let bytes = blob;
        let len = blob.len().next_multiple_of(4096);
        self.bake_into_child(child, ARGV_COPY_WINDOW, layout::ARGV_VA, len, Rights::READ, &move |dst: &mut [u8]| {
            // The pages are fresh and zeroed: only the live bytes move.
            dst[..bytes.len()].copy_from_slice(bytes);
        })?;
        tasks::gave(receiver, tranche::Entry { kind: tranche::ROLE_ARGV, handle: 0, badge: blob.len() as u64, aux: layout::ARGV_VA });
        Ok(())
    }

    fn fork_space(&mut self, source: u64, pool: u64, linked: bool) -> Result<u64, (u64, u64)> {
        let child = new_space(self.group).map_err(|code| (permabi::PM_E_RESOURCES, code as u64))?;
        let proc = nomad::caps::owned_word(child.0);
        let pool_cap = nomad::caps::Cap::from_word(pool);
        self.purse = pool;
        let source = nomad::caps::handle_of(source);
        let mut snapshot = mem::as_snapshot(
            source, child, pool_cap.handle(), pool_cap.kind(), layout::TRANCHE_VA as usize,
        );
        if linked && matches!(snapshot, SysResult::Ok(_)) {
            let policy = libshared::SharedPolicy::default();
            for (start, end) in [
                (policy.arena_floor, policy.arena_ceiling),
                (libshared::entry::START_TLS_FLOOR, libshared::entry::START_TLS_VA),
            ] {
                snapshot = mem::as_snapshot_range(
                    source, child, pool_cap.handle(), pool_cap.kind(), start as usize, end as usize,
                );
                if matches!(snapshot, SysResult::Err(_)) {
                    break;
                }
            }
        }
        // The snapshot is of the memory that is the parent's own; the kept
        // program they both run is mapped again.
        let lent = tasks::lent_to(nomad::caps::owned_word(source.0)).map(|lent| lent.again(child)).transpose();
        match (snapshot, lent) {
            (SysResult::Ok(_), Ok(lent)) => {
                if let Some(lent) = lent {
                    tasks::runs(proc, lent);
                }
                Ok(proc)
            }
            (SysResult::Ok(_), Err(code)) => {
                release_child(proc);
                Err((permabi::PM_E_RESOURCES, code))
            }
            (SysResult::Err(code), _) => {
                release_child(proc);
                let status = match code {
                    nomad::abi::code::UNAVAILABLE => permabi::PM_E_FORK_BUSY,
                    nomad::abi::code::BAD_SYSCALL => permabi::PM_E_FORK_UNSUPPORTED,
                    _ => permabi::PM_E_RESOURCES,
                };
                Err((status, code as u64))
            }
        }
    }

    fn fork_fs(&mut self, source: u64) -> Result<u64, u64> {
        self.clone_fs(source, 0, fs::FS_CLONE_HANDLES).map(|(cap, _)| cap)
    }

    fn fork_start(
        &mut self, proc: u64, entry: u64, frame: u64, tls: u64, death: u64, pid: u64,
    ) -> Result<(), u64> {
        let entries = tasks::given(proc);
        self.bake_tranche(proc, &entries)?;
        let ctx = self.create_context(proc)?;
        if let SysResult::Err(code) = task::task_tls(ctx, CapKind::Owned, tls as usize) {
            return Err(code as u64);
        }
        if let SysResult::Err(code) = task::task_ctx_regs(
            ctx, CapKind::Owned, entry as usize, frame as usize - 8,
            layout::TRANCHE_VA as usize, frame as usize,
        ) {
            return Err(code as u64);
        }
        self.watch_ctx(proc, death, pid)?;
        match task::task_start(ctx, CapKind::Owned) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(code) => Err(code as u64),
        }
    }

    fn task_start(
        &mut self,
        proc: u64,
        ip: u64,
        sp: u64,
        _arg: u64,
        _tls: u64,
        death: Option<(u64, u64)>,
    ) -> Result<(), u64> {
        // 1. The tranche: the birthright grants this launch minted, in
        //    mint order, baked into one page (the loader's discipline —
        //    the child discovers its caps by role, never by
        //    enumeration). `arg` (the old first-granted-id word) and
        //    `tls` (always 0 on this pipeline) are superseded by the
        //    start registers below.
        let entries = tasks::given(proc);
        let self_as_handle = entries.iter().find(|e| e.kind == tranche::ROLE_SELF_AS)
            .map_or(0, |e| e.handle);
        self.bake_tranche(proc, &entries)?;
        let ctx = self.create_context(proc)?;
        // The FS base (2026-12-07): the main thread's TCB, from the
        // load's ROLE_TLS word (a child loaded before it has none and
        // keeps the zero base).
        let tls = entries.iter().find(|e| e.kind == tranche::ROLE_TLS).and_then(nomad::tls::from_entry);
        let tls_region = if entries.iter().any(|e| e.kind == tranche::ROLE_STARTUP_LINK) {
            libshared::entry::START_TLS_VA
        } else {
            self.tls_region
        };
        if let Some(t) = tls
            && let SysResult::Err(c) = task::task_tls(ctx, CapKind::Owned, (tls_region + t.tp_offset()) as usize)
        {
            return Err(c as u64);
        }
        if let SysResult::Err(c) = task::task_ctx_regs(
            ctx,
            CapKind::Owned,
            ip as usize,
            sp as usize,
            layout::TRANCHE_VA as usize,
            self_as_handle as usize,
        ) {
            return Err(c as u64);
        }
        if let Some((ep, badge)) = death {
            self.watch_ctx(proc, ep, badge)?;
        }
        match task::task_start(ctx, CapKind::Owned) {
            SysResult::Ok(_) => {}
            SysResult::Err(c) => return Err(c as u64),
        }
        Ok(())
    }

    fn task_destroy(&mut self, proc: u64) -> Result<(), u64> {
        // The kill path: the threads die first (nomad kills contexts,
        // not spaces), then the space's ownership is revoked — the
        // kernel's reap+teardown refunds the grants — and the frames
        // the load drew go back to the purse.
        if let Some(ctx) = tasks::ctx_of(proc) {
            if let SysResult::Err(c) = task::task_kill(nomad::caps::handle_of(ctx as u64), CapKind::Owned) {
                return Err(c as u64);
            }
        }
        release_child(proc);
        self.images.trim(free_pages());
        Ok(())
    }

    fn task_release(&mut self, proc: u64) {
        // The main thread is dead already.
        release_child(proc);
        self.images.trim(free_pages());
    }

    fn doorbell(&mut self, proc: u64) {
        if let Some(ctx) = tasks::ctx_of(proc) {
            // Best effort: the door word is queued already, the app
            // reads it at its next poll point at the latest.
            let _ = task::task_kick(nomad::caps::handle_of(ctx as u64), CapKind::Owned);
        }
    }

    fn door_send(&mut self, door: u64, word: u64) -> Result<(), u64> {
        // The v3 signal word: the manager OWNS the app's service
        // channel (its `endpoint_create`, its slot the pid) — a plain
        // `IPC_SEND` on it. The app's libposix drains the door at its
        // poll points (the marked word's high bit tells it from every
        // other word the channel can carry). Never a blocking send: an
        // app that does not drain its door must not park the manager.
        match nomad::ipc::ipc_try_send(nomad::caps::handle_of(door as u64), CapKind::Owned, word as usize) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(nomad::abi::code::IPC_WOULD_BLOCK) => Err(permabi::PM_E_RESOURCES),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn wake(&mut self, wake: u64, badge: u64) -> Result<(), u64> {
        // The parked wait's wake: `SLEEP_WAKE` on the sync-object
        // reference the caller conveyed (the mint's right word was
        // SIGNAL — the waker's own), badged with the dead pid — the
        // parked caller's park ends, its re-poll reaps.
        match nomad::sleep::sleep_wake(
            nomad::caps::handle_of(wake as u64),
            nomad::caps::kind_of(wake as u64),
            badge as usize,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn cpu_time(&mut self, proc: u64) -> u64 {
        // The child's space cap (READ): the kernel's per-process clock.
        match nomad::time::as_cpu_time(nomad::caps::handle_of(proc), nomad::caps::kind_of(proc)) {
            SysResult::Ok(ticks) => ticks as u64,
            SysResult::Err(_) => 0,
        }
    }

    fn fs_clone_session(&mut self, fs_cap: u64, handles: u32, flags: u64) -> Result<Option<(u64, u64)>, u64> {
        self.clone_fs(fs_cap, handles, flags).map(Some)
    }

    fn fs_lock_move(&mut self, source: u64, target: u64, commit: bool) -> Result<(), u64> {
        let mut conn = ReadConn::open(source, self.as_cap, self.ring_va + 0x2000).ok_or(0x1F2u64)?;
        let void = CapHandle(VOID_CAP as usize);
        let mut msg = nomad::MsgRegs::ZEROED;
        msg.r[1] = if commit { fs::FS_OP_LOCK_MOVE_COMMIT } else { fs::FS_OP_LOCK_MOVE_PREPARE };
        msg.r[2] = 1;
        msg.r[4] = target;
        let mut reply_caps = [void; 4];
        conn.get().call(&mut msg, &[void; 4], &mut reply_caps).map_err(|_| 0x1F3u64)?;
        for cap in reply_caps {
            if cap != void {
                let _ = nomad::cap::cap_destroy(cap);
            }
        }
        let reply = fs::Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[VOID_CAP; 4]);
        if reply.status == fs::FS_OK { Ok(()) } else { Err(reply.status) }
    }

    fn fs_give(&mut self, source: u64, target: u64, handles: &[u64]) -> Result<(), u64> {
        self.fs_hand(source, target, handles.iter().map(|&h| (fs::FS_OP_GIVE, h)))
    }

    fn fs_scope(&mut self, source: u64, target: u64, dirs: &[(u64, bool)]) -> Result<(), u64> {
        let word = |&(h, read_only)| (if read_only { fs::FS_OP_SCOPE_READ } else { fs::FS_OP_SCOPE_FULL }, h);
        self.fs_hand(source, target, dirs.iter().map(word))
    }

    fn net_word(&mut self, door: u64, op: u64, a0: u64, a1: u64) -> Result<(), u64> {
        if door == 0 || door == VOID_CAP || self.net_manager == 0 {
            return Err(permabi::PM_E_NO_SERVICE);
        }
        let mut conn = ReadConn::open(self.net_manager, self.as_cap, self.ring_va + 0x2000).ok_or(0x1F4u64)?;
        let void = CapHandle(VOID_CAP as usize);
        let mut msg = nomad::MsgRegs::ZEROED;
        let data = netsockabi::Request { op, tag: 1, a0, a1 }.data();
        msg.r[1..5].copy_from_slice(&data);
        let mut reply_caps = [void; 4];
        conn.get().call(&mut msg, &[void; 4], &mut reply_caps).map_err(|_| 0x1F5u64)?;
        for cap in reply_caps {
            if cap.0 as u64 != VOID_CAP {
                let _ = nomad::cap::cap_destroy(cap);
            }
        }
        let reply = netsockabi::Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]]);
        if reply.status != netsockabi::NS_OK {
            return Err(reply.status);
        }
        Ok(())
    }

    fn fs_end_session(&mut self, fs_cap: u64) {
        if fs_cap == 0 || fs_cap == VOID_CAP {
            return;
        }
        if let Some(mut conn) = ReadConn::open(fs_cap, self.as_cap, self.ring_va + 0x2000) {
            let void = CapHandle(VOID_CAP as usize);
            let mut msg = nomad::MsgRegs::ZEROED;
            msg.r[1] = fs::FS_OP_END_SESSION;
            msg.r[2] = 1;
            let mut reply_caps = [void; 4];
            let _ = conn.get().call(&mut msg, &[void; 4], &mut reply_caps);
        }
        let _ = self.cap_drop(fs_cap);
    }

    fn pool_split(&mut self, parent_pool: u64, most: usize, own: bool) -> Option<u64> {
        if parent_pool == 0 || parent_pool == VOID_CAP {
            return None;
        }
        let handle = nomad::caps::handle_of(parent_pool);
        let kind = nomad::caps::kind_of(parent_pool);
        let left = match nomad::mem::pool_query(handle, kind) {
            SysResult::Ok(p) => p,
            SysResult::Err(_) => return None,
        };
        if !own
            && let Some(keep) = srv_exec::image::keep(left)
            && let SysResult::Ok(h) = nomad::mem::pool_ceiling(handle, kind, most, keep)
        {
            return Some(nomad::caps::Cap::owned(h).word());
        }
        let quota = srv_exec::image::share(left, most)?;
        match nomad::mem::pool_split(handle, kind, quota, usize::MAX) {
            SysResult::Ok(h) => Some(nomad::caps::Cap::owned(h).word()),
            SysResult::Err(_) => None,
        }
    }

    fn memory_limit(&mut self, proc: u64, most: usize) {
        if let Some(group) = tasks::group_of(proc) {
            let _ = nomad::task_group::task_group_limit(group, CapKind::Owned, nomad::abi::TG_QUOTA_MEM, most as u64);
        }
    }

    fn pool_drop(&mut self, pool: u64) {
        if pool == 0 || pool == VOID_CAP {
            return;
        }
        let _ = self.cap_drop(pool);
    }

    fn reserve_stack(&mut self, proc: u64, pool: u64, stack_top: u64) -> Result<(), u64> {
        match mem::mem_reserve(
            nomad::caps::handle_of(pool),
            nomad::caps::kind_of(pool),
            nomad::caps::handle_of(proc),
            nomad::caps::kind_of(proc),
            (stack_top - layout::STACK_RESERVE_BYTES) as usize,
            (layout::STACK_RESERVE_BYTES - layout::STACK_BYTES) as usize,
            Rights::READ.union(Rights::WRITE),
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(code) => Err(code as u64),
        }
    }

    fn cap_drop(&mut self, cap: u64) -> Result<(), u64> {
        // The cap-table hygiene word: a conveyed reference the answer
        // did not spend (a reaped-before-registration wake handle). A
        // REF destruction is the receiver's own word (the reference
        // count's release); a refusal is the kernel's own idempotence,
        // never ours to fail the answer on.
        let handle = nomad::caps::handle_of(cap as u64);
        let _ = match nomad::caps::kind_of(cap as u64) {
            CapKind::Owned => nomad::cap::cap_destroy_owned(handle),
            _ => nomad::cap::cap_destroy(handle),
        };
        Ok(())
    }

    fn ticket_mint(&mut self, id: u64) -> Result<u64, u64> {
        // A reference to the private anchor: TRANSFER only — the holder
        // can move it (to the class server, which moves it back here),
        // never copy it (no MINT), wait or signal on it. The badge is
        // the ticket id; derived references keep it (the kernel's
        // `derive`), so it cannot be re-badged on the way.
        let anchor = self.anchor.ok_or(srv_exec::launch::WATCH_GAP)?;
        match nomad::cap::cap_mint(anchor, CapKind::Owned, Rights::TRANSFER, id as usize) {
            SysResult::Ok(h) => Ok(nomad::caps::Cap::reference(h).word()),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn ticket_check(&mut self, ticket: u64) -> Option<u64> {
        let anchor = self.anchor?;
        let (h, k) = (nomad::caps::handle_of(ticket), nomad::caps::kind_of(ticket));
        // Identity first: a reference to OUR anchor, or a forgery.
        let genuine = matches!(
            nomad::cap::cap_same(h, k, anchor, CapKind::Owned),
            SysResult::Ok(1)
        );
        let badge = if genuine { cap_badge(h, k) } else { None };
        // Spent either way (a refused attempt must not leave a
        // reference behind in the manager's table).
        let _ = nomad::cap::cap_destroy(h);
        badge
    }

    fn proc_same(&mut self, cap: u64, proc: u64) -> bool {
        // Identity only (the v8 cross-box signal): the conveyed
        // reference names the SAME task as the manager's own lever —
        // a forged handle under a look-alike badge fails CAP_SAME.
        // Nothing is spent here; the handler drops the conveyance.
        matches!(
            nomad::cap::cap_same(
                nomad::caps::handle_of(cap),
                nomad::caps::kind_of(cap),
                nomad::caps::handle_of(proc),
                nomad::caps::kind_of(proc),
            ),
            SysResult::Ok(1)
        )
    }

    fn sink_badge(&mut self, sink: u64) -> Option<u64> {
        // A channel reference the manager can send on: the kernel's own
        // record (type, rights, badge) — never the server's word.
        let (h, k) = (nomad::caps::handle_of(sink), nomad::caps::kind_of(sink));
        let mut buf = [0u8; 32];
        match nomad::cap::cap_info(h, k, buf.as_mut_ptr() as usize, buf.len()) {
            SysResult::Ok(32) => {}
            _ => return None,
        }
        let info = nomad::cap::parse_cap_info(&buf);
        let writable = (info.rights_kind as u32) & Rights::WRITE.0 != 0;
        (info.object_type == KOBJ_CHANNEL && writable).then_some(info.badge)
    }

    fn sink_send(&mut self, sink: u64, word: u64) -> srv_exec::watch::SinkSend {
        // Never parks the keeper's loop: a full ring keeps the event
        // for the next pass, a closed or vanished sink drops the row.
        match nomad::ipc::ipc_try_send(
            nomad::caps::handle_of(sink),
            nomad::caps::kind_of(sink),
            word as usize,
        ) {
            SysResult::Ok(_) => srv_exec::watch::SinkSend::Sent,
            SysResult::Err(c) if c == nomad::abi::code::IPC_WOULD_BLOCK => srv_exec::watch::SinkSend::Full,
            SysResult::Err(_) => srv_exec::watch::SinkSend::Dead,
        }
    }

    fn load_suspended(
        &mut self,
        image_handle: u64,
        oracle: &dyn GateOracle,
        ask: &GateRequest,
        libs: &[srv_exec::manifest::LibPin],
        plugin_dirs: &[srv_exec::manifest::PluginDir],
        posix_root: bool,
    ) -> Result<(u64, u64, u64, u64), LoadRefusal> {
        // The load's authorities: the group (the child's AS_CREATE)
        // and the armed request (the reads' session and purse).
        if self.group == 0 || self.fs_cap == VOID_CAP || self.purse == VOID_CAP {
            return Err(LoadRefusal::Other(linkabi::LINK_E_NO_AUTHORITY));
        }
        // 1. The image: kept from an earlier launch, or read whole.
        let mut conn = ReadConn::open(self.fs_cap, self.as_cap, self.ring_va)
            .ok_or(LoadRefusal::Other(linkabi::LINK_E_NO_AUTHORITY))?;
        let (mut image, digest) = self.image(&mut conn, image_handle).map_err(LoadRefusal::Other)?;
        let (at, len) = match &image {
            Pages::Kept(kept) => (kept.va(), kept.len()),
            Pages::Own(own, len) => (own.va, *len),
        };
        // SAFETY: the image has that much mapped there and outlives the
        // slice; the parse and the copies only read. Of `Own` pages some are
        // given away at the very end, when nothing reads them any more.
        let bytes = unsafe { core::slice::from_raw_parts(at as *const u8, len) };
        // 2. The gate consult — BEFORE the first map (§3.3: no
        //    unsigned byte reaches a task's address space). The digest
        //    is of the very bytes the load would map; the oracle is
        //    either the local gate or the `PM_OP_AUTHORIZE` round-trip
        //    (the remote gate — fail-closed is the seam's own law). It is
        //    asked every time, kept image or not: the manifest is this
        //    launch's.
        match oracle.verdict(&digest, ask) {
            Admit::Refused => return Err(LoadRefusal::Gate),
            Admit::Admitted | Admit::Unsigned => {}
        }
        // 3. Parse (fail-closed: a lying image is a parse error, never
        //    a half-copied child).
        let parsed = elfobj::parse(bytes).map_err(|_| LoadRefusal::Other(linkabi::LINK_E_FORMAT))?;
        let dynamic = elfobj::needs_dynamic_linker(bytes)
            .map_err(|_| LoadRefusal::Other(linkabi::LINK_E_FORMAT))?;
        if elfobj::segments_share_page(&parsed)
            || (dynamic && parsed.kind != elfobj::ImageKind::Dyn)
        {
            return Err(LoadRefusal::Other(linkabi::LINK_E_FORMAT));
        }
        if dynamic {
            let dyn_info = libshared::Dynamic::parse(bytes, &parsed)
                .map_err(|_| LoadRefusal::Other(linkabi::LINK_E_FORMAT))?;
            for needed in &dyn_info.needed {
                if !libs.iter().any(|p| p.name() == needed.as_bytes()) {
                    return Err(LoadRefusal::Other(linkabi::LINK_E_FORMAT));
                }
            }
        }
        // 4. The child: a fresh address space in a group of its own.
        let child = new_space(self.group).map_err(|_| LoadRefusal::Other(linkabi::LINK_E_RESOURCES))?;
        let result = (|| {
            // 5. The segments: the loader's placement — PIE images at the
            //    IMAGE_BASE arena (RIP-relative code resolves as
            //    assembled), static ones at their own vaddrs.
            //    ASLR (2026-12-10): a PIE lands at a random base and its
            //    stack at a random top, from the kernel CSPRNG; without
            //    one (an unseeded generator) the fixed layout, logged.
            let (aslr_base, stack_top, aslr_tls) = aslr_placement();
            let base = match parsed.kind {
                elfobj::ImageKind::Dyn => aslr_base,
                elfobj::ImageKind::Exec => 0,
            };
            // The static TLS template (2026-12-07): placement VA, checked
            // before the first segment lands.
            let template = match parsed.tls {
                Some(t) => nomad::tls::Template { vaddr: base + t.vaddr, filesz: t.filesz, memsz: t.memsz, align: t.align },
                None => nomad::tls::Template::NONE,
            };
            if template.validate().is_err() {
                return Err(LoadRefusal::Other(linkabi::LINK_E_FORMAT));
            }
            let tls = parsed.tls.is_some().then_some(&template);
            let segments = &parsed.segments[..parsed.count];
            // The read buffer's own pages, for the child as they are: they
            // leave the buffer last, once nothing reads it any more.
            let given = |seg: &elfobj::Segment| {
                srv_exec::image::whole_pages(seg).filter(|range| !nomad::reloc::lands_in(bytes, range, tls))
            };
            for seg in segments {
                install_segment(self, child, seg, given(seg), base, bytes, tls).map_err(LoadRefusal::Other)?;
            }
            // 6. Map the initial RW stack. Launch reserves space for growth
            //    after choosing the child's runtime pool.
            if let SysResult::Err(_) = mem::mem_anon(
                nomad::caps::handle_of(self.purse as u64),
                nomad::caps::kind_of(self.purse as u64),
                child,
                CapKind::Owned,
                (stack_top - layout::STACK_BYTES) as usize,
                layout::STACK_BYTES as usize,
                Rights::READ.union(Rights::WRITE),
            ) {
                return Err(LoadRefusal::Other(linkabi::LINK_E_RESOURCES));
            }
            // 7. The main thread's TLS region (every child: `fs:[0]` is
            //    valid; with PT_TLS the template sits below it), and its
            //    tranche word for the lift (`task_start` binds TASK_TLS).
            let link_vaddr = parsed.tls.map_or(0, |t| t.vaddr);
            let init = nomad::tls::init_bytes(
                bytes,
                parsed.segments.iter().take(parsed.count).map(|s| (s.file_off, s.vaddr, s.filesz)),
                link_vaddr,
                template.filesz,
            )
            .ok_or(LoadRefusal::Other(linkabi::LINK_E_FORMAT))?;
            let tls_region = if dynamic { libshared::entry::START_TLS_VA } else { aslr_tls };
            self.tls_region = tls_region;
            nomad::tls::install_main_region_at(
                tls_region,
                child,
                (nomad::caps::handle_of(self.purse as u64), nomad::caps::kind_of(self.purse as u64)),
                (nomad::caps::handle_of(self.as_cap as u64), nomad::caps::kind_of(self.as_cap as u64)),
                LOAD_COPY_WINDOW as usize,
                &template,
                init,
                &|dst: &mut [u8]| nomad::reloc::apply_raw(bytes, link_vaddr, dst, base, Some(&template)),
            )
            .map_err(|e| match e {
                nomad::tls::InstallError::Template(_) => LoadRefusal::Other(linkabi::LINK_E_FORMAT),
                nomad::tls::InstallError::Kernel(_) => LoadRefusal::Other(linkabi::LINK_E_RESOURCES),
            })
            .map(|_| ())?;
            let word = nomad::tls::tranche_entry(&template);
            tasks::gave(nomad::caps::owned_word(child.0), tranche::Entry { kind: word.kind, handle: 0, badge: word.badge, aux: word.aux });
            if dynamic {
                let startup = unsafe {
                    libshared::entry::prepare(
                        conn.get(), image_handle, child, nomad::caps::Cap::from_word(self.as_cap),
                        LOAD_COPY_WINDOW as usize, bytes, base, posix_root,
                    )
                }
                .map_err(|_| LoadRefusal::Other(linkabi::LINK_E_RESOURCES))?;
                tasks::gave(nomad::caps::owned_word(child.0), tranche::Entry { kind: startup.kind, handle: startup.handle, badge: startup.badge, aux: startup.aux });
            } else if let Some(relro) = parsed.relro.as_ref().filter(|range| !range.is_empty()) {
                if let SysResult::Err(_) = mem::mem_protect(
                    child, (base + relro.start) as usize, (relro.end - relro.start) as usize, Rights::READ,
                ) {
                    return Err(LoadRefusal::Other(linkabi::LINK_E_RESOURCES));
                }
            }
            // A static program opens libraries too, if it may.
            if dynamic || !plugin_dirs.is_empty() {
                let mut pin_refs = alloc::vec::Vec::with_capacity(libs.len());
                for p in libs {
                    pin_refs.push((p.name(), &p.pin));
                }
                let dir_refs: alloc::vec::Vec<&[u8]> = plugin_dirs.iter().map(|d| d.path()).collect();
                let mut pin_page = [0u8; 4096];
                let pin_len = libshared::entry::encode_lib_policy(&mut pin_page, &pin_refs, &dir_refs)
                    .ok_or(LoadRefusal::Other(linkabi::LINK_E_FORMAT))?;
                self.bake_into_child(
                    child,
                    LIB_PINS_COPY_WINDOW,
                    layout::LIB_PINS_VA,
                    4096,
                    Rights::READ,
                    &|dst: &mut [u8]| dst[..pin_len].copy_from_slice(&pin_page[..pin_len]),
                )
                .map_err(|_| LoadRefusal::Other(linkabi::LINK_E_RESOURCES))?;
                tasks::gave(nomad::caps::owned_word(child.0), tranche::Entry { kind: tranche::ROLE_LIB_PINS, handle: 0, badge: pin_len as u64, aux: layout::LIB_PINS_VA });
            }
            // Which pages go is settled before the first one does.
            let gifts: alloc::vec::Vec<_> = segments.iter().filter_map(|seg| Some((*seg, given(seg)?))).collect();
            let entry = base + parsed.entry;
            let mut lent = match &image {
                Pages::Kept(kept) => Some(Lent::new(kept.clone())),
                Pages::Own(..) => None,
            };
            for (seg, range) in gifts {
                let at = (seg.file_off + (range.start - seg.vaddr)) as usize;
                let (len, va) = ((range.end - range.start) as usize, base + range.start);
                match (&mut image, &mut lent) {
                    (_, Some(lent)) => lent.add(child, at, len, va, seg.kind == elfobj::KIND_RX),
                    (Pages::Own(own, _), _) => own.give(at, len, child, va, rights_of(&seg)),
                    (Pages::Kept(_), None) => unreachable!("lent above"),
                }
                .map_err(LoadRefusal::Other)?;
            }
            if let Some(lent) = lent {
                tasks::runs(nomad::caps::owned_word(child.0), lent);
            }
            Ok((
                // The child's AS handle: the unique word the registry's
                // task book keys on (the TCB does not exist until the
                // lift — the pipeline's own order).
                // Ours by creation: the owned cap word (`nomad::caps`).
                nomad::caps::owned_word(child.0),
                entry,
                stack_top,
                nomad::caps::owned_word(child.0),
            ))
        })();
        if result.is_err() {
            let proc = nomad::caps::owned_word(child.0);
            let _ = self.task_destroy(proc);
        }
        result
    }
}

/// How many programs there is room for ([`srv_exec::registry::apps_for`]).
static PROGRAMS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(srv_exec::registry::APPS_MIN);

/// A child's space, in a group of its own under the applications'
/// (`group`): the name all its threads die by.
fn new_space(group: u64) -> Result<CapHandle, u32> {
    tasks::bury(None);
    let parent = nomad::caps::Cap::from_word(group);
    let own = match nomad::task_group::task_group_create(parent.handle(), parent.kind()) {
        SysResult::Ok(h) => CapHandle(h),
        SysResult::Err(code) => return Err(code),
    };
    // The machine has eight channels for each program it has room for, and
    // 4096 threads: no program takes them from all the others.
    let channels = PROGRAMS.load(core::sync::atomic::Ordering::Relaxed) as u64;
    let _ = nomad::task_group::task_group_limit(own, CapKind::Owned, nomad::abi::TG_QUOTA_CHANNELS, channels);
    let _ = nomad::task_group::task_group_limit(own, CapKind::Owned, nomad::abi::TG_QUOTA_WORKERS, 1024);
    match mem::as_create(own, CapKind::Owned) {
        SysResult::Ok(h) => {
            tasks::born(nomad::caps::owned_word(h), own);
            Ok(CapHandle(h))
        }
        SysResult::Err(code) => {
            tasks::bury(Some(own));
            Err(code)
        }
    }
}

/// Everything the manager holds for a child goes back: its threads (the
/// main one's end ends the program), the space
/// (revoked, then dropped — a half-built child with live grant refs
/// refuses the drop; the revoke already killed them), the context's
/// cap, the grant log rows.
fn release_child(proc: u64) {
    if let Some(group) = tasks::group_of(proc) {
        // One call marks as many as the kernel's queue takes; it is empty
        // again when the next one comes.
        while matches!(nomad::task_group::task_group_kill(group, CapKind::Owned), SysResult::Ok(1..)) {}
    }
    let _ = nomad::cap::cap_revoke(nomad::caps::handle_of(proc as u64));
    let _ = nomad::cap::cap_destroy_owned(nomad::caps::handle_of(proc as u64));
    if let Some(row) = tasks::forget(proc) {
        if let Some(ctx) = row.ctx {
            let _ = nomad::cap::cap_destroy_owned(nomad::caps::handle_of(ctx as u64));
        }
        tasks::bury(Some(row.group));
    }
    // The child's memory is anonymous: it dies with its space.
}


/// A program's file in memory.
enum Pages {
    /// The manager's own pages, for all who run it.
    Kept(Rc<Image>),
    /// Pages of who launched it, for this launch; and how many bytes.
    Own(AnonImageBuf, usize),
}

/// The pages the manager can still draw.
fn free_pages() -> usize {
    match mem::pool_query(nomad::window::pool(), CapKind::Ref) {
        SysResult::Ok(pages) => pages,
        SysResult::Err(_) => 0,
    }
}

impl RealSeam {
    /// The file's bytes and their hash. A file whose content has a name is
    /// read once and kept ([`srv_exec::cache`]).
    fn image(&mut self, conn: &mut ReadConn, handle: u64) -> Result<(Pages, ImageDigest), u64> {
        if self.asks_the_file_server()
            && let Some((name, size)) = content(conn.get(), handle)
        {
            if let Some((image, digest)) = self.images.by_name(name) {
                return Ok((Pages::Kept(image), digest));
            }
            if let Some((image, digest)) = self.read_to_keep(conn, handle, name, size) {
                return Ok((Pages::Kept(image), digest));
            }
        }
        // The buffer is order-0 anonymous pages, never one contiguous block:
        // under fragmentation a big block is not there to be had.
        let mut image = AnonImageBuf::new(self, IMAGE_SPAN_BASE, LOAD_IMAGE_PAGES * 4096);
        let len = read_image(self, conn.get(), handle, &mut |needed| image.ensure(needed).map(|()| IMAGE_SPAN_BASE as usize))?;
        // SAFETY: the reads filled that much of the span.
        let bytes = unsafe { core::slice::from_raw_parts(IMAGE_SPAN_BASE as *const u8, len) };
        let digest = Sha256::digest(bytes).into();
        Ok((Pages::Own(image, len), digest))
    }

    /// Whether the session a program is read through is the file server's.
    /// Whoever launches may name any server for it; one of their own would
    /// say of its file that it is a program checked before.
    fn asks_the_file_server(&self) -> bool {
        let (own, door) = (nomad::caps::Cap::from_word(self.fs_cap), nomad::caps::Cap::from_word(self.fs_door));
        self.fs_door != 0
            && matches!(nomad::cap::cap_same(own.handle(), own.kind(), door.handle(), door.kind()), SysResult::Ok(1))
    }

    /// Reads the file into pages to keep. `None`: no room, or it did not
    /// work out; it is read for this launch alone then.
    fn read_to_keep(&mut self, conn: &mut ReadConn, handle: u64, name: u64, size: u64) -> Option<(Rc<Image>, ImageDigest)> {
        let size = usize::try_from(size).ok().filter(|&size| size > 0 && size <= LOAD_IMAGE_PAGES * 4096)?;
        let pages = size.div_ceil(4096);
        self.images.trim(free_pages().saturating_sub(pages));
        let window = self.images.room(pages)?;
        let mut image = Image::new(nomad::caps::Cap::from_word(self.as_cap), window, LOAD_IMAGE_PAGES * 4096, size).ok()?;
        let va = image.va();
        let read = read_image(self, conn.get(), handle, &mut |needed| {
            if needed <= size { Ok(va) } else { Err(linkabi::LINK_E_BOUNDS) }
        });
        if read != Ok(size) {
            return None;
        }
        image.seal().ok()?;
        let digest: ImageDigest = Sha256::digest(image.bytes()).into();
        // One name before and after: these are the bytes it stands for.
        // Otherwise the file changed meanwhile, and they go by their hash.
        let name = Some(name).filter(|&name| content(conn.get(), handle) == Some((name, size as u64)));
        Some((self.images.keep(image, window, pages, digest, name), digest))
    }
}

/// The name of what the file holds now, and its size (`FS_OP_CONTENT`).
fn content(session: &mut nomad::session::ClientSession, handle: u64) -> Option<(u64, u64)> {
    ask_fs(session, [fs::FS_OP_CONTENT, 1, handle, 0], CapHandle(VOID_CAP as usize)).ok()
}

fn copy_fs_window(as_cap: u64, frame: u64, dest: u64, len: u64) -> Result<(), u64> {
    const SUBWINDOW: usize = SIDECAR_SCRATCH as usize + 4096;
    let cap = CapHandle(frame as usize);
    let aspace = nomad::caps::Cap::from_word(as_cap);
    // Pinned: the page is from the file server the caller named, and may
    // go with it at any moment.
    let mapped = mem::mem_map_pinned(cap, CapKind::Ref, aspace.handle(), aspace.kind(), SUBWINDOW, Rights::READ);
    if let SysResult::Ok(_) = mapped {
        // Both windows are mapped and the READ reply was bounded to one page.
        unsafe { core::ptr::copy_nonoverlapping(SUBWINDOW as *const u8, dest as *mut u8, len as usize) };
        let _ = mem::mem_unmap_kind(aspace.handle(), aspace.kind(), SUBWINDOW, 4096);
    }
    let _ = nomad::cap::cap_destroy(cap);
    if let SysResult::Err(_) = mapped {
        return Err(linkabi::LINK_E_RESOURCES);
    }
    Ok(())
}

/// One read's connection to the caller's FS identity: closed (BYE,
/// the ring unmapped, the connection's sender dropped) when the read
/// ends, whatever its outcome — the server's connection table and our
/// ring span are reused by the next launch.
struct ReadConn {
    session: Option<nomad::session::ClientSession>,
    as_cap: u64,
}

impl ReadConn {
    fn open(fs_cap: u64, as_cap: u64, ring: u64) -> Option<Self> {
        let session = nomad::session::ClientSession::connect_conveyed(
            nomad::caps::handle_of(fs_cap),
            nomad::caps::kind_of(fs_cap),
            nomad::window::pool(),
            nomad::caps::handle_of(as_cap),
            ring as usize,
        )
        .ok()?;
        Some(Self { session: Some(session), as_cap })
    }

    fn get(&mut self) -> &mut nomad::session::ClientSession {
        self.session.as_mut().expect("open until dropped")
    }
}

impl Drop for ReadConn {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            session.disconnect(nomad::caps::handle_of(self.as_cap), nomad::caps::kind_of(self.as_cap));
        }
    }
}

/// Reads the whole image file through the caller's FS session, a data
/// area (64 KiB) at a time: its length. `room` says where the file goes, with
/// memory there for so many bytes of it.
fn read_image(
    seam: &RealSeam,
    session: &mut nomad::session::ClientSession,
    handle: u64,
    room: &mut dyn FnMut(usize) -> Result<usize, u64>,
) -> Result<usize, u64> {
    // The area is one block: with none to be had it settles for a page.
    let order = fs::FS_DATA_MAX_PAGES.trailing_zeros() as usize;
    let area = ImageMapping::new(seam, IMAGE_SCRATCH, order).or_else(|_| ImageMapping::new(seam, IMAGE_SCRATCH, 0))?;
    let void = CapHandle(VOID_CAP as usize);
    let ride = match nomad::cap::cap_mint(
        area.frame, CapKind::Owned,
        Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER), 0,
    ) {
        SysResult::Ok(h) => CapHandle(h),
        SysResult::Err(_) => return Err(linkabi::LINK_E_RESOURCES),
    };
    ask_fs(session, [fs::FS_OP_BIND_DATA, 1, 0, 0], ride)?;
    let word = fs::data_arg(handle, area.len as u32).ok_or(linkabi::LINK_E_BAD_HANDLE)?;
    let mut offset = 0usize;
    loop {
        let tag = (offset / area.len) as u64 + 2;
        let n = ask_fs(session, [fs::FS_OP_READ_DATA, tag, word, offset as u64], void)?.0 as usize;
        if n > area.len {
            return Err(linkabi::LINK_E_RESOURCES);
        }
        if n == 0 {
            return Ok(offset);
        }
        let base = room(offset + n)?;
        // SAFETY: the server filled the area's first `n` bytes; `room`
        // vouched for the buffer that far, and the two never overlap.
        unsafe { core::ptr::copy_nonoverlapping(area.va as *const u8, (base + offset) as *mut u8, n) };
        offset += n;
    }
}

/// One request of the image reader: the reply's two words. `cap` goes with
/// it; one that never left is destroyed here.
fn ask_fs(session: &mut nomad::session::ClientSession, words: [u64; 4], cap: CapHandle) -> Result<(u64, u64), u64> {
    let void = CapHandle(VOID_CAP as usize);
    let mut msg = nomad::MsgRegs::ZEROED;
    msg.r[1..5].copy_from_slice(&words);
    let mut reply_caps = [void; 4];
    if session.call(&mut msg, &[cap, void, void, void], &mut reply_caps).is_err() {
        if cap != void {
            let _ = nomad::cap::cap_destroy(cap);
        }
        return Err(linkabi::LINK_E_RESOURCES);
    }
    let reply = fs::Reply::decode(
        &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &reply_caps.map(|cap| cap.0 as u64),
    );
    match reply.status {
        _ if reply.tag != words[1] => Err(linkabi::LINK_E_RESOURCES),
        fs::FS_OK => Ok((reply.result0, reply.result1)),
        fs::FS_E_NOT_FOUND => Err(linkabi::LINK_E_NOT_FOUND),
        fs::FS_E_BAD_HANDLE => Err(linkabi::LINK_E_BAD_HANDLE),
        _ => Err(linkabi::LINK_E_RESOURCES),
    }
}

/// On-demand anonymous image buffer (order-0 pages via `MEM_ANON`, grown in
/// 64 KiB chunks, unmapped whole on drop). Never requires contiguous high-order
/// physical memory.
struct AnonImageBuf {
    purse: nomad::caps::Cap,
    aspace: nomad::caps::Cap,
    va: usize,
    mapped: usize,
    cap: usize,
    /// What [`Self::give`] took out, as offsets.
    gone: alloc::vec::Vec<core::ops::Range<usize>>,
}

impl AnonImageBuf {
    const CHUNK: usize = 64 * 1024;

    fn new(seam: &RealSeam, va: u64, cap: usize) -> Self {
        Self {
            purse: nomad::caps::Cap::from_word(seam.purse),
            aspace: nomad::caps::Cap::from_word(seam.as_cap),
            va: va as usize,
            mapped: 0,
            cap,
            gone: alloc::vec::Vec::new(),
        }
    }

    /// Moves whole pages of the buffer into the child. Nothing may read
    /// them here afterwards.
    fn give(&mut self, at: usize, len: usize, child: CapHandle, child_va: u64, rights: Rights) -> Result<(), u64> {
        let step = nomad::abi::MEM_MOVE_MAX_PAGES * 4096;
        // A call moves all or nothing, so `gone` is always the truth.
        for done in (0..len).step_by(step) {
            let part = step.min(len - done);
            let from = at + done;
            if let SysResult::Err(_) = mem::mem_move(
                self.aspace.handle(), self.aspace.kind(), child, CapKind::Owned,
                self.va + from, child_va as usize + done, part, rights,
            ) {
                return Err(linkabi::LINK_E_RESOURCES);
            }
            self.gone.push(from..from + part);
        }
        Ok(())
    }

    fn ensure(&mut self, needed: usize) -> Result<(), u64> {
        if needed <= self.mapped {
            return Ok(());
        }
        if needed > self.cap {
            return Err(linkabi::LINK_E_BOUNDS);
        }
        let target = needed.next_multiple_of(Self::CHUNK).min(self.cap);
        let add = target - self.mapped;
        match mem::mem_anon(
            self.purse.handle(),
            self.purse.kind(),
            self.aspace.handle(),
            self.aspace.kind(),
            self.va + self.mapped,
            add,
            Rights::READ.union(Rights::WRITE),
        ) {
            SysResult::Ok(_) => {
                self.mapped = target;
                Ok(())
            }
            SysResult::Err(_) => Err(linkabi::LINK_E_RESOURCES),
        }
    }
}

impl Drop for AnonImageBuf {
    fn drop(&mut self) {
        srv_exec::image::gaps(self.mapped, &mut self.gone, |r| {
            let _ = mem::mem_unmap_kind(self.aspace.handle(), self.aspace.kind(), self.va + r.start, r.len());
        });
    }
}

struct ImageMapping {
    aspace: nomad::caps::Cap,
    /// The image span's own cap: the FS fills it through a minted
    /// reference (shared memory needs a cap); destroyed on drop.
    frame: CapHandle,
    va: usize,
    len: usize,
}

impl ImageMapping {
    fn new(seam: &RealSeam, va: u64, order: usize) -> Result<Self, u64> {
        let purse = nomad::caps::Cap::from_word(seam.purse);
        let frame = match mem::mem_alloc_kind(purse.handle(), purse.kind(), order) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return Err(linkabi::LINK_E_RESOURCES),
        };
        let aspace = nomad::caps::Cap::from_word(seam.as_cap);
        let va = va as usize;
        let rights = Rights::READ.union(Rights::WRITE);
        if mem::mem_map(frame, CapKind::Owned, aspace.handle(), aspace.kind(), va, rights).err().is_some() {
            let _ = nomad::cap::cap_destroy_owned(frame);
            return Err(linkabi::LINK_E_RESOURCES);
        }
        Ok(Self { aspace, frame, va, len: 4096 << order })
    }
}

impl Drop for ImageMapping {
    fn drop(&mut self) {
        let _ = mem::mem_unmap_kind(self.aspace.handle(), self.aspace.kind(), self.va, self.len);
        let _ = nomad::cap::cap_destroy_owned(self.frame);
    }
}

fn rights_of(seg: &elfobj::Segment) -> Rights {
    match seg.kind {
        elfobj::KIND_RX => Rights::READ.union(Rights::EXEC),
        elfobj::KIND_RW => Rights::READ.union(Rights::WRITE),
        _ => Rights::READ,
    }
}

/// Installs one segment but for its `given` pages, which come later as
/// they are ([`AnonImageBuf::give`]): fresh zeroed pages in our own space,
/// the file's bytes, the image's relocations (`nomad::reloc`), then the
/// pages move into the child (any count, no cap survives).
fn install_segment(
    seam: &RealSeam,
    child: CapHandle,
    seg: &elfobj::Segment,
    given: Option<core::ops::Range<u64>>,
    base: u64,
    bytes: &[u8],
    tls: Option<&nomad::tls::Template>,
) -> Result<(), u64> {
    let from = seg.vaddr & !0xfff;
    let end = (seg.vaddr + seg.memsz).checked_next_multiple_of(4096).ok_or(linkabi::LINK_E_FORMAT)?;
    let given = given.unwrap_or(end..end);
    let file = bytes.get(seg.file_off as usize..).and_then(|b| b.get(..seg.filesz as usize)).ok_or(linkabi::LINK_E_FORMAT)?;
    for piece in [from..given.start, given.end..end] {
        if piece.is_empty() {
            continue;
        }
        // The segment's own bytes in this piece, as link addresses.
        let lo = piece.start.max(seg.vaddr);
        let hi = piece.end.min(seg.vaddr + seg.memsz);
        let stored = hi.min(seg.vaddr + seg.filesz);
        let mut fill = |dst: &mut [u8]| {
            // The pages arrive zeroed: what the file does not store stays so.
            let dst = &mut dst[(lo - piece.start) as usize..(hi - piece.start) as usize];
            if lo < stored {
                let src = &file[(lo - seg.vaddr) as usize..(stored - seg.vaddr) as usize];
                dst[..src.len()].copy_from_slice(src);
            }
            nomad::reloc::apply_raw(bytes, lo, dst, base, tls);
        };
        nomad::loader::anon_install(
            (nomad::caps::handle_of(seam.purse), nomad::caps::kind_of(seam.purse)),
            (nomad::caps::handle_of(seam.as_cap), nomad::caps::kind_of(seam.as_cap)),
            (child, CapKind::Owned),
            LOAD_COPY_WINDOW as usize,
            (base + piece.start) as usize,
            (piece.end - piece.start) as usize,
            rights_of(seg),
            &mut fill,
        )
        .map_err(|_| linkabi::LINK_E_RESOURCES)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The remote gate (the AUTHORIZE consult's client — SRV.Perm's door)
// ---------------------------------------------------------------------------

/// Where the gate consult's session ring maps (one 8 KiB span — the
/// AUTHORIZE calls' own lane to SRV.Perm's door).
const GATE_RING_BASE: u64 = 0x0000_6700_0000_0000;
/// The gate frame's window (the permgate record's page — the consult
/// writes it here, mapped once at composition).
const GATE_WINDOW: u64 = 0x0000_6800_0000_0000;

/// The remote gate: SRV.Perm's door behind the [`GateOracle`] seam —
/// one session, one scratch frame, the `PM_OP_AUTHORIZE` round-trip
/// per verdict. The consult writes the permgate record into its own
/// frame, mints a transferable READ reference, conveys it with the
/// request; the reply's verdict word answers. A refused transport is
/// [`Admit::Refused`] — fail-closed is the seam's own law (a dead
/// gate is a refusal, never an unsigned pass).
struct RemoteGate {
    /// The consult's whole state — single-threaded by the run loop's
    /// documented world (the owned-caps tables' own stance).
    inner: UnsafeCell<RemoteGateInner>,
}

struct RemoteGateInner {
    session: nomad::session::ClientSession,
    frame: CapHandle,
    tag: u64,
}

// SAFETY: the consult's only caller is the single-threaded run loop
// (the server's documented world — one loop, no re-entrancy).
unsafe impl Sync for RemoteGate {}

impl RemoteGate {
    /// Composes the consult over the conveyed gate door: one session
    /// ring, one scratch frame (mapped RW at the window, permanent —
    /// pools have no free). `None` — the wiring refused (the
    /// composition falls to the local gate and says so loudly).
    fn new(perm_door: u64, pool: CapHandle, as_cap: u64) -> Option<Self> {
        let session = nomad::session::ClientSession::connect_conveyed(
            nomad::caps::handle_of(perm_door as u64),
            nomad::caps::kind_of(perm_door as u64),
            pool,
            nomad::caps::handle_of(as_cap as u64),
            GATE_RING_BASE as usize,
        )
        .ok()?;
        let frame = match mem::mem_alloc_kind(pool, CapKind::Ref, 0) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return None,
        };
        if let SysResult::Err(_) = mem::mem_map(
            frame,
            CapKind::Owned,
            nomad::caps::handle_of(as_cap as u64),
            nomad::caps::kind_of(as_cap as u64),
            GATE_WINDOW as usize,
            Rights::READ.union(Rights::WRITE),
        ) {
            return None;
        }
        Some(Self { inner: UnsafeCell::new(RemoteGateInner { session, frame, tag: 1 }) })
    }
}

impl GateOracle for RemoteGate {
    fn verdict(&self, image_digest: &[u8; 32], ask: &GateRequest) -> Admit {
        // SAFETY: the single writer (the run loop's documented world —
        // the consult happens inside a launch, the loop's own step).
        let inner = unsafe { &mut *self.inner.get() };
        // 1. The record: the image digest joins the ask's halves in
        //    the consult's own frame (mapped once, at composition).
        let record = permgate::GateFrame {
            image_digest: *image_digest,
            manifest_digest: ask.manifest_digest,
            sig: ask.sig,
        };
        // SAFETY: the window covers exactly the frame's page; the
        // single-threaded consult is the mapping's only user.
        unsafe {
            permgate::write_frame(
                core::slice::from_raw_parts_mut(GATE_WINDOW as *mut u8, 4096),
                &record,
            );
        }
        // 2. The ride: a minted transferable reference (an owned
        //    handle cannot ride the channel itself) — fresh per call,
        //    the FS reads' own discipline.
        let ride = match nomad::cap::cap_mint(
            inner.frame,
            CapKind::Owned,
            Rights::READ.union(Rights::MAP).union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => {
                nomad::log::log(b"exec: gate refused: frame mint");
                return Admit::Refused;
            }
        };
        // 3. The consult: `[op, tag, 0, 0]`, the frame in caps[0].
        let tag = inner.tag;
        inner.tag = tag.wrapping_add(1);
        let mut msg = nomad::MsgRegs::ZEROED;
        msg.r[1] = permabi::PM_OP_AUTHORIZE;
        msg.r[2] = tag;
        let void = CapHandle(nomad::wire::VOID_CAP as usize);
        let caps = [ride, void, void, void];
        let mut reply_caps = [void; 4];
        if inner.session.call(&mut msg, &caps, &mut reply_caps).is_err() {
            nomad::log::log(b"exec: gate refused: transport");
            return Admit::Refused; // the transport died: fail-closed
        }
        let reply = permabi::Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
            &[
                reply_caps[0].0 as u64,
                reply_caps[1].0 as u64,
                reply_caps[2].0 as u64,
                reply_caps[3].0 as u64,
            ],
        );
        if reply.tag != tag || reply.status != permabi::PM_OK {
            nomad::log::log(if reply.tag != tag {
                b"exec: gate refused: reply tag" as &[u8]
            } else {
                b"exec: gate refused: perm status"
            });
            return Admit::Refused;
        }
        match reply.word0 {
            word if word == permabi::PM_AUTH_VERIFIED => Admit::Admitted,
            word if word == permabi::PM_AUTH_UNSIGNED => Admit::Unsigned,
            word => {
                let _ = word;
                nomad::log::log(b"exec: gate refused: verdict REFUSED");
                Admit::Refused
            }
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
    nomad::log::log(b"exec: up (nomad tranche)");
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = tranche::Tranche::parse(page) else {
        boot_fail(1, b"exec: tranche incomplete");
    };
    let Some(as_entry) = tranche.first(tranche::ROLE_SELF_AS) else {
        boot_fail(1, b"exec: no self-AS in tranche");
    };
    let as_cap = as_entry.handle;
    let Some(doorbell) = tranche.first(tranche::ROLE_DOORBELL) else {
        boot_fail(1, b"exec: no doorbell in tranche");
    };
    let doorbell = doorbell.handle;
    let sender = tranche.first(tranche::ROLE_DOOR_MINT).map_or(0, |entry| entry.handle);
    let Some(pool) = tranche.first(tranche::ROLE_POOL) else {
        boot_fail(1, b"exec: no pool in tranche");
    };
    // The window manager's pool draw (the loop's session rings, the
    // tranche frames, the heap's pages) — installed once, at
    // composition, before any allocation can need it.
    nomad::window::set_pool(nomad::caps::handle_of(pool.handle as u64));
    // The children's AS_CREATE authority; `0` = not granted — the
    // load stage refuses by name until the loader conveys one.
    let group = tranche.first(tranche::ROLE_GROUP).map_or(0, |e| e.handle);
    if group == 0 {
        nomad::log::log(b"exec: no group (launches refuse)");
    }

    // The self-keeper conveyance: no tranche role conveys the old
    // kernel's `server.keeper` start cap, so the composition arms
    // none — every launched app runs un-kept (the keeper_set seam's
    // kernel-gap note owns the story; the old code's own "not
    // granted" world).
    let keeper_start = 0;

    // The gate's door: SRV.Perm's connect grant — the tranche's
    // ROLE_SERVICE entry under the gate's own brand ("pgsv"). Present,
    // the remote consult (the AUTHORIZE round-trip over its session);
    // absent, the compiled-in local gate answers — the perm-less dev
    // world, loudly logged (the same dev key the old monolith ran;
    // the composition's documented fallback, never a silent pass).
    let perm_door = tranche
        .all(tranche::ROLE_SERVICE)
        .find(|e| e.badge == permabi::PM_GATE_BRAND)
        .map(|e| e.handle);
    // SRV.Auth's door: the apps' `auth` grants (none — the service
    // refuses at launch, loudly, never a silent pass).
    let auth_door = tranche
        .all(tranche::ROLE_SERVICE)
        .find(|e| e.badge == permabi::PM_AUTH_BRAND)
        .map_or(0, |e| e.handle);
    // The file server's door for the apps' `media` grants.
    let media_door = tranche
        .all(tranche::ROLE_SERVICE)
        .find(|e| e.badge == permabi::PM_MEDIA_BRAND)
        .map_or(0, |e| e.handle);
    // SRV.Net's door for the apps' `net` grants.
    let net_door = tranche
        .all(tranche::ROLE_SERVICE)
        .find(|e| e.badge == permabi::PM_NET_BRAND)
        .map_or(0, |e| e.handle);
    // SRV.Dev's door for the apps' `devices` grants (the catalog, read-only).
    let devices_door = tranche
        .all(tranche::ROLE_SERVICE)
        .find(|e| e.badge == permabi::PM_DEVICES_BRAND)
        .map_or(0, |e| e.handle);
    // SRV.Pkg's door for the apps' `pkg` grants.
    let pkg_door = tranche
        .all(tranche::ROLE_SERVICE)
        .find(|e| e.badge == permabi::PM_PKG_BRAND)
        .map_or(0, |e| e.handle);
    // srv-audio's door for the apps' `audio` grants.
    let audio_door = tranche
        .all(tranche::ROLE_SERVICE)
        .find(|e| e.badge == permabi::PM_AUDIO_BRAND)
        .map_or(0, |e| e.handle);
    // The file server's door for the apps' `install` grants.
    let install_door = tranche
        .all(tranche::ROLE_SERVICE)
        .find(|e| e.badge == permabi::PM_INSTALL_BRAND)
        .map_or(0, |e| e.handle);
    let remote =
        perm_door.and_then(|d| RemoteGate::new(d, nomad::caps::handle_of(pool.handle as u64), as_cap));
    let local;
    let gate: &dyn GateOracle = match &remote {
        Some(gate) => gate as &dyn GateOracle,
        None => {
            nomad::log::log(b"exec: no perm gate (local dev key)");
            local = LocalGate::new(DEV_PUBKEY, true);
            &local
        }
    };

    let pages = match nomad::mem::pool_query(nomad::window::pool(), CapKind::Ref) {
        SysResult::Ok(left) => Some(left as u64),
        SysResult::Err(_) => None,
    };
    let most = srv_exec::registry::apps_for(pages);
    nomad::log::log(alloc::format!("exec: room for {most} programs").as_bytes());
    PROGRAMS.store(most, core::sync::atomic::Ordering::Relaxed);
    let mut apps = Apps::new(most);
    let mut pending = ArgvStore::new();
    let mut waits = srv_exec::serve::PendingWaits::new();
    let mut watches = srv_exec::watch::Watches::new();
    let mut pipes = srv_exec::pipes::Pipes::new();
    let mut memfds = srv_exec::memfds::Memfds::new();
    let mut seam = RealSeam::new(as_cap, group);
    seam.auth_notify = sender;
    seam.fs_door = media_door;
    // The doors come unbadged (each app's grant gets its own badge); the
    // manager's own calls ride senders badged with its brands.
    let own_sender = |door: u64, brand: u64| -> u64 {
        if door == 0 {
            return 0;
        }
        match nomad::cap::cap_mint(
            nomad::caps::handle_of(door),
            nomad::caps::kind_of(door),
            Rights::WRITE.union(Rights::TRANSFER),
            brand as usize,
        ) {
            SysResult::Ok(h) => nomad::caps::Cap::new(h, CapKind::Ref).word(),
            SysResult::Err(_) => {
                nomad::log::log(b"exec: no own sender at a door");
                0
            }
        }
    };
    seam.net_manager = own_sender(net_door, permabi::PM_NET_BRAND);
    seam.auth_self = own_sender(auth_door, permabi::PM_AUTH_BRAND);
    let mut world = LoopWorld {
        registry: &mut apps,
        // The caller's pending conveyor (the process round's store —
        // the birth blob and the armed respawn; the stack of a
        // never-returning root is the server's own permanence).
        pending: &mut pending,
        // The parked-waits store (the park round's own — the wake
        // handles the parking callers conveyed; the same fixed-slot
        // discipline the registry rides).
        waits: &mut waits,
        // The watch plane (v6): the class servers' death/exec
        // subscriptions — the keeper's deliveries fan out from here.
        watches: &mut watches,
        // v11: the pipes the manager owns (B.3).
        pipes: &mut pipes,
        // v14: the shared memory objects.
        memfds: &mut memfds,
        // The death watches' landing zone: the same doorbell the loop
        // parks on (a notification arriving between requests queues on
        // it; one parked wait serves both kinds) — the dev server's
        // wiring. The watch itself is the kernel-gap round's.
        authority: LaunchAuthority { keeper_start, service_ep: sender, death_ep: doorbell, auth_door, media_door, net_door, devices_door, pkg_door, audio_door, install_door },
        // The verdict source: SRV.Perm's door when the birthright
        // conveys it, the compiled-in local gate otherwise.
        gate,
    };
    // The loop: the exit word is the supervisor's cue (the srv-auth
    // shape; the dead-client discipline is the shared loop's own).
    let code = run(
        &mut world,
        &mut seam,
        nomad::caps::handle_of(doorbell as u64),
        nomad::caps::handle_of(as_cap as u64),
    );
    exit(code as u64);
}

/// The child's `(image base, stack top)`: randomized from the kernel
/// CSPRNG, the fixed layout when it has nothing to give.
fn aslr_placement() -> (u64, u64, u64) {
    match (nomad::random::u64(), nomad::random::u64()) {
        (Ok(w1), Ok(w2)) => {
            let (base, stack) = layout::aslr(w1);
            (base, stack, layout::aslr_tls(w2))
        }
        _ => {
            nomad::log::log(b"exec: no randomness, fixed layout (no ASLR)");
            (layout::IMAGE_BASE, layout::STACK_TOP, nomad::tls::MAIN_REGION_VA)
        }
    }
}
