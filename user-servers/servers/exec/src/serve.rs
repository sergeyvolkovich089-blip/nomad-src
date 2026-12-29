//! The PM_ABI dispatcher: one pure function from a decoded request
//! to the reply — no kernel effects of its own (the launch rides the
//! seam, the kill/status/wait ride the registry and the pending
//! store), so the host tests cover the whole protocol surface.
//!
//! The process round's own words ride here: the **pending store**
//! (`ArgvStore` — the birth blob the caller streams in 16-byte
//! `PM_OP_ARGV` appends, plus the armed respawn word), the **pid
//! coordinates** (KILL/STATUS/WAIT/RESPAWN address the pid, the
//! cap-slot index), and the **zombie discipline** (a death sets the
//! row's exit word, a WAIT consumes it — the row retires only then;
//! a respawn REKEYS the standing row onto the replacement, the old
//! ctx's death word re-badged to the suppression bit dies quietly).

extern crate alloc;

use alloc::vec::Vec;
use permabi::{
    PM_ARGV_MAX, PM_DEATH_SUPPRESS, PM_E_ARGS, PM_E_BAD_FLAGS, PM_E_BAD_OPCODE, PM_E_BAD_TICKET,
    PM_E_NO_TASK, PM_E_RESOURCES, PM_E_TABLE_FULL, PM_OP_ARGV, PM_OP_KILL,
    PM_OP_RESPAWN, PM_OP_SIGNAL, PM_OP_STATUS, PM_OP_UNWATCH, PM_OP_WAIT, PM_OP_WATCH,
    PM_OP_WATCH_TICKET, PM_SIGNAL_MARK, PM_WAIT_FLAG_NOHANG, PM_WAIT_FLAG_PARK, PM_WAIT_PARKED,
    Reply, Request, VOID_CAP,
};

use crate::launch::{LaunchAuthority, LaunchSeam, Limits, launch};
use crate::registry::{App, Apps, Retired};
use crate::watch::{KILL_WORD, WatchRefusal, Watches};

// ---------------------------------------------------------------------------
// The parked-waits table (the v3 park round)
// ---------------------------------------------------------------------------

/// How many parked `WAIT`s the manager tracks (one per parking caller
/// — the waits are the CALLER's words; the budget is the honest v1).
pub const WAITS_MAX: usize = 64;

/// One registered parked wait: the badge that asked, the pid it waits
/// on (`0` = any child of the brand), and the **wake handle** the
/// caller conveyed (a minted sync-object reference — the death's wake
/// is the manager's own word: the badge the wake carries is the dead
/// pid, the caller's re-poll reaps the zombie).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingWait {
    /// The waiting caller's badge (the re-poll's identity word).
    brand: u64,
    /// The waited pid (`0` = any child of the brand).
    pid: u64,
    /// The conveyed wake handle (the manager's own view — the reference
    /// the CALLER minted off its own sleep object).
    wake: u64,
}

/// The parked-waits table (the fixed-slot discipline — the registry's
/// own shape): the `WAIT|PARK` registration, the death's wake scan, the
/// kill/reap retire scans. Pure over its rows; the composition root
/// owns one alongside the registry.
#[derive(Debug)]
pub struct PendingWaits {
    rows: [Option<PendingWait>; WAITS_MAX],
}

impl PendingWaits {
    pub const fn new() -> Self {
        Self {
            rows: [None; WAITS_MAX],
        }
    }

    /// Registers (or re-arms) a parked wait. A caller re-arming the same
    /// (brand, pid) replaces its row — an event loop re-arms after each
    /// wake without filling the table. `Ok(Some(old))` — the replaced
    /// wake handle, the caller drops it; `Err(())` — the table is full.
    pub fn register(&mut self, brand: u64, pid: u64, wake: u64) -> Result<Option<u64>, ()> {
        if let Some(w) = self.rows.iter_mut().flatten().find(|w| w.brand == brand && w.pid == pid) {
            return Ok(Some(core::mem::replace(&mut w.wake, wake)));
        }
        let Some(slot) = self.rows.iter_mut().find(|r| r.is_none()) else {
            return Err(());
        };
        *slot = Some(PendingWait { brand, pid, wake });
        Ok(None)
    }

    /// The rows a death of `pid` wakes (the dead pid's own row, and the
    /// any-child rows — `pid == 0`'s word; the any-child rows wake on
    /// ANY child of the registering brand, the caller's re-poll sorts
    /// whose zombie it was). The caller drives the wakes and drops the
    /// rows.
    pub fn wakees_of(&self, dead_pid: u64) -> Vec<(u64, u64)> {
        self.rows
            .iter()
            .flatten()
            .filter(|w| w.pid == dead_pid || w.pid == 0)
            .map(|w| (w.wake, dead_pid))
            .collect()
    }

    /// Retires the rows whose wake handle is `handle` (the wake's own
    /// second half — one wake, one row).
    pub fn retire(&mut self, handle: u64) {
        for r in self.rows.iter_mut() {
            if let Some(w) = r {
                if w.wake == handle {
                    *r = None;
                }
            }
        }
    }

    /// Retires every row of `brand` (a dead session's cleanup — the
    /// conveyed wake references die with it).
    pub fn retire_brand(&mut self, brand: u64) {
        for r in self.rows.iter_mut() {
            if let Some(w) = r {
                if w.brand == brand {
                    *r = None;
                }
            }
        }
    }

    /// How many rows live (the verification surface).
    pub fn len(&self) -> usize {
        self.rows.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for PendingWaits {
    fn default() -> Self {
        Self::new()
    }
}

/// The caller's pending conveyor: the **birth blob** (the
/// argv/envp/fd-map bytes streamed in ahead of a launch — one slot,
/// the launches are strictly sequential on the one loop; the first
/// append claims the slot for the calling brand, a foreign brand's
/// append over a pending blob refuses) and the **armed respawn**
/// (the pid the NEXT launch of this brand displaces — the exec
/// relay's word). A launch attempt consumes both (a failed launch
/// re-sends — the honest word, never a stale blob riding twice).
/// The v10 launch attributes ([`permabi::PM_OP_LAUNCH_ATTR`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchAttrs {
    /// Ignored (low 32 bits) and blocked (high 32) events.
    pub signals: Option<u64>,
    /// The child's group (0 — its own pid).
    pub pgroup: Option<u64>,
    /// The child starts its own session.
    pub setsid: bool,
    /// v11 `PIPE_PASS`: pipe ends the child gets, `id << 2 | ends`.
    pub passes: [u64; PASSES_MAX],
    pub npasses: usize,
    /// v12 `FILE_PASS`: FS handles of the caller the child gets.
    pub files: [u64; permabi::PM_FILE_PASSES_MAX],
    pub nfiles: usize,
    /// v13 `SOCK_PASS`: SRV.Net sockets of the caller the child gets.
    pub socks: [u64; permabi::PM_SOCK_PASSES_MAX],
    pub nsocks: usize,
    /// v14 `MEMFD_PASS`: shared memory objects the child holds too.
    pub memfds: [u64; permabi::PM_MEMFD_PASSES_MAX],
    pub nmemfds: usize,
    /// v18 `SCOPE_READ`/`SCOPE_FULL`: the only directories the child sees,
    /// as (FS handle, to read only).
    pub scopes: [(u64, bool); permabi::PM_SCOPES_MAX],
    pub nscopes: usize,
}

/// The most pipes one launch hands on (each takes three grants).
pub const PASSES_MAX: usize = 4;

impl LaunchAttrs {
    pub const NONE: Self = Self {
        signals: None, pgroup: None, setsid: false, passes: [0; PASSES_MAX], npasses: 0,
        files: [0; permabi::PM_FILE_PASSES_MAX], nfiles: 0,
        socks: [0; permabi::PM_SOCK_PASSES_MAX], nsocks: 0,
        memfds: [0; permabi::PM_MEMFD_PASSES_MAX], nmemfds: 0,
        scopes: [(0, false); permabi::PM_SCOPES_MAX], nscopes: 0,
    };

    /// The shared memory objects the child gets.
    pub fn memfds(&self) -> &[u64] {
        &self.memfds[..self.nmemfds]
    }

    /// The sockets the child gets.
    pub fn socks(&self) -> &[u64] {
        &self.socks[..self.nsocks]
    }

    /// The FS handles the child gets.
    pub fn files(&self) -> &[u64] {
        &self.files[..self.nfiles]
    }

    /// The passes as (id, ends).
    pub fn passes(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.passes[..self.npasses].iter().map(|w| (w >> 2, w & 3))
    }
}

pub struct ArgvStore {
    /// The claiming brand (the blob's owner — `0` when empty).
    brand: u64,
    /// The armed respawn's pid (`None` = a plain launch next).
    displace: Option<u64>,
    /// `NARROW`: the rights the next launch withholds.
    withhold: u64,
    /// `LAUNCH_ATTR` (v10): the next launch's group words.
    attrs: LaunchAttrs,
    /// The blob bytes.
    blob: alloc::vec::Vec<u8>,
}

impl ArgvStore {
    pub const fn new() -> Self {
        Self {
            brand: 0,
            displace: None,
            withhold: 0,
            attrs: LaunchAttrs::NONE,
            blob: alloc::vec::Vec::new(),
        }
    }

    /// Appends one 16-byte chunk (two little-endian words). The first
    /// append on an empty store claims it for `brand`; a foreign
    /// brand's append over a pending blob refuses (the detail word =
    /// the pending length); an append past the budget refuses (the
    /// detail = the budget).
    pub fn append(&mut self, brand: u64, w0: u64, w1: u64) -> Result<usize, usize> {
        if !self.claim(brand) {
            return Err(self.len());
        }
        if self.len() + 16 > PM_ARGV_MAX || self.blob.try_reserve(16).is_err() {
            return Err(PM_ARGV_MAX);
        }
        self.blob.extend_from_slice(&w0.to_le_bytes());
        self.blob.extend_from_slice(&w1.to_le_bytes());
        Ok(self.len())
    }

    /// Arms the respawn word: the NEXT launch of this brand displaces
    /// `pid`'s row (the authority was the caller's own — the badge or
    /// the launching brand; the dispatcher checked before arming).
    pub fn arm(&mut self, brand: u64, pid: u64) -> bool {
        if !self.claim(brand) {
            return false;
        }
        self.displace = Some(pid);
        true
    }

    /// `NARROW`: the next launch of `brand` withholds `rights` (words
    /// add up). `false` — another brand's launch is pending.
    pub fn narrow(&mut self, brand: u64, rights: u64) -> bool {
        if !self.claim(brand) {
            return false;
        }
        self.withhold |= rights;
        true
    }

    /// `LAUNCH_ATTR`: one attribute of the next launch of `brand`.
    /// `false` — another brand's launch is pending, or no such attribute.
    pub fn attr(&mut self, brand: u64, kind: u64, value: u64) -> bool {
        let scope = matches!(kind, permabi::PM_ATTR_SCOPE_READ | permabi::PM_ATTR_SCOPE_FULL);
        if !(scope || matches!(kind, permabi::PM_ATTR_SIGNALS | permabi::PM_ATTR_PGROUP | permabi::PM_ATTR_SETSID))
            || scope && self.brand == brand && self.attrs.nscopes == permabi::PM_SCOPES_MAX
            || !self.claim(brand)
        {
            return false;
        }
        match kind {
            _ if scope => {
                self.attrs.scopes[self.attrs.nscopes] = (value, kind == permabi::PM_ATTR_SCOPE_READ);
                self.attrs.nscopes += 1;
            }
            permabi::PM_ATTR_SIGNALS => self.attrs.signals = Some(value),
            permabi::PM_ATTR_PGROUP => self.attrs.pgroup = Some(value),
            _ => self.attrs.setsid = true,
        }
        true
    }

    /// `PIPE_PASS`: the next launch of `brand` hands on `ends` of pipe
    /// `id` (checked by the caller). `false` — another brand's launch is
    /// pending, or the launch passes [`PASSES_MAX`] already.
    pub fn pass(&mut self, brand: u64, id: u64, ends: u64) -> bool {
        if !self.claim(brand) || self.attrs.npasses == PASSES_MAX {
            return false;
        }
        self.attrs.passes[self.attrs.npasses] = id << 2 | ends;
        self.attrs.npasses += 1;
        true
    }

    /// `FILE_PASS`: the next launch of `brand` hands on its FS handle
    /// `handle` (srv-fs checks it at the launch). A handle named twice
    /// passes once. `false` — another brand's launch is pending, or the
    /// launch passes [`permabi::PM_FILE_PASSES_MAX`] already.
    pub fn pass_file(&mut self, brand: u64, handle: u64) -> bool {
        if !self.claim(brand) {
            return false;
        }
        if self.attrs.files().contains(&handle) {
            return true;
        }
        if self.attrs.nfiles == permabi::PM_FILE_PASSES_MAX {
            return false;
        }
        self.attrs.files[self.attrs.nfiles] = handle;
        self.attrs.nfiles += 1;
        true
    }

    /// `SOCK_PASS`: the next launch of `brand` hands on its socket
    /// `handle` (SRV.Net checks it at the launch); the rules of
    /// [`Self::pass_file`].
    pub fn pass_sock(&mut self, brand: u64, handle: u64) -> bool {
        if handle == 0 || !self.claim(brand) {
            return false;
        }
        if self.attrs.socks().contains(&handle) {
            return true;
        }
        if self.attrs.nsocks == permabi::PM_SOCK_PASSES_MAX {
            return false;
        }
        self.attrs.socks[self.attrs.nsocks] = handle;
        self.attrs.nsocks += 1;
        true
    }

    /// `MEMFD_PASS`: the next launch of `brand` hands on object `id`
    /// (the caller holds it — checked by the dispatcher).
    pub fn pass_memfd(&mut self, brand: u64, id: u64) -> bool {
        if !self.claim(brand) {
            return false;
        }
        if self.attrs.memfds().contains(&id) {
            return true;
        }
        if self.attrs.nmemfds == permabi::PM_MEMFD_PASSES_MAX {
            return false;
        }
        self.attrs.memfds[self.attrs.nmemfds] = id;
        self.attrs.nmemfds += 1;
        true
    }

    /// The store is `brand`'s: empty, or already its own.
    fn claim(&mut self, brand: u64) -> bool {
        if self.blob.is_empty() && self.displace.is_none() && self.withhold == 0 && self.attrs == LaunchAttrs::NONE {
            self.brand = brand;
        }
        self.brand == brand
    }

    /// Takes the whole pending word: the blob, the armed respawn, the
    /// withheld rights and the attributes. The store resets: a launch
    /// attempt, success or refusal, consumes everything. Another brand's
    /// pending words stay: a launch never takes a stranger's argv,
    /// respawn or narrowing.
    pub fn consume(&mut self, brand: u64) -> (alloc::vec::Vec<u8>, Option<u64>, u64, LaunchAttrs) {
        if self.brand != brand {
            return (alloc::vec::Vec::new(), None, 0, LaunchAttrs::NONE);
        }
        (
            core::mem::take(&mut self.blob),
            self.displace.take(),
            core::mem::take(&mut self.withhold),
            core::mem::replace(&mut self.attrs, LaunchAttrs::NONE),
        )
    }

    /// The pending length (the progress word an `ARGV` reply answers).
    pub fn len(&self) -> usize {
        self.blob.len()
    }
}

impl Default for ArgvStore {
    fn default() -> Self {
        Self::new()
    }
}

/// The loader's whole state the dispatcher runs on: the registry, the
/// pending conveyor, the parked-waits table (the v3 word), the launch
/// authorities, and the **gate oracle** — the verdict source (the
/// remote `PM_OP_AUTHORIZE` consult in the real composition, the
/// compiled-in local gate in the perm-less dev world and the host
/// tests).
pub struct Perm<'a> {
    pub registry: &'a mut Apps,
    /// The caller's pending birth blob and respawn word (the process
    /// round's conveyor — the composition root owns the store; the
    /// host tests hand one in).
    pub pending: &'a mut ArgvStore,
    /// The parked `WAIT|PARK` rows (the park round's own conveyor).
    pub waits: &'a mut PendingWaits,
    /// The watch plane (v6): tickets and the class servers' death/exec
    /// subscriptions.
    pub watches: &'a mut Watches,
    pub authority: LaunchAuthority,
    /// The verdict source the launch consults before the first map
    /// (the loader split's own word: the signature check lives in
    /// SRV.Perm now, the consult is the seam).
    pub gate: &'a dyn permgate::GateOracle,
    /// v11: the pipes the manager owns.
    pub pipes: &'a mut crate::pipes::Pipes,
    /// v14: the shared memory objects the manager owns.
    pub memfds: &'a mut crate::memfds::Memfds,
}

/// The v11 pipe requests: only a living app (it holds ends under its pid).
fn pipe_op<S: LaunchSeam>(state: &mut Perm<'_>, seam: &mut S, req: &Request, brand: u64) -> Reply {
    use crate::pipes::PipeRefusal;
    let Some(me) = caller_row(state.registry, brand).filter(|a| a.exit.is_none()) else {
        return Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY);
    };
    let refusal = |r: PipeRefusal| match r {
        PipeRefusal::Full => Reply::err(req.tag, PM_E_TABLE_FULL),
        PipeRefusal::NotHeld => Reply::err_detail(req.tag, permabi::PM_E_NO_AUTHORITY, req.arg),
        PipeRefusal::Kernel(d) => Reply::err_detail(req.tag, permabi::PM_E_RESOURCES, d),
    };
    if req.opcode == permabi::PM_OP_PIPE_PASS {
        if !state.pipes.holds(me.pid, req.arg, req.arg2) {
            return refusal(PipeRefusal::NotHeld);
        }
        return if state.pending.pass(brand, req.arg, req.arg2) {
            Reply::status(req.tag, 0, 0)
        } else {
            Reply::err(req.tag, PM_E_ARGS)
        };
    }
    let Some(ps) = seam.pipe_seam() else {
        return Reply::err(req.tag, permabi::PM_E_NO_SERVICE);
    };
    let done = match req.opcode {
        permabi::PM_OP_PIPE_CREATE => state.pipes.create(ps, me.pid, me.proc_cap),
        permabi::PM_OP_PIPE_CAPS => state.pipes.caps(ps, me.pid, me.proc_cap, req.arg),
        _ => state.pipes.close(ps, me.pid, req.arg, req.arg2).map(|()| (0, 0)),
    };
    match done {
        Ok((w0, w1)) => Reply::status(req.tag, w0, w1),
        Err(r) => refusal(r),
    }
}

/// The v14 object words: the caller is a living app.
fn memfd_op<S: LaunchSeam>(state: &mut Perm<'_>, seam: &mut S, req: &Request, brand: u64) -> Reply {
    use crate::memfds::MemfdRefusal;
    let Some(me) = caller_row(state.registry, brand).filter(|a| a.exit.is_none()) else {
        return Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY);
    };
    let refusal = |r: MemfdRefusal| match r {
        MemfdRefusal::Full => Reply::err(req.tag, PM_E_TABLE_FULL),
        MemfdRefusal::NotHeld => Reply::err_detail(req.tag, permabi::PM_E_NO_AUTHORITY, req.arg),
        MemfdRefusal::Args => Reply::err(req.tag, PM_E_ARGS),
        MemfdRefusal::Kernel(d) => Reply::err_detail(req.tag, permabi::PM_E_RESOURCES, d),
    };
    let done = match req.opcode {
        permabi::PM_OP_MEMFD_CREATE => state.memfds.create(me.pid).map(|id| (id, 0)),
        permabi::PM_OP_MEMFD_SIZE => state.memfds.size(me.pid, req.arg).map(|n| (n, 0)),
        permabi::PM_OP_MEMFD_PASS => {
            if !state.memfds.holds(me.pid, req.arg) {
                Err(MemfdRefusal::NotHeld)
            } else if state.pending.pass_memfd(brand, req.arg) {
                Ok((0, 0))
            } else {
                Err(MemfdRefusal::Args)
            }
        }
        op => {
            let Some(ms) = seam.memfd_seam() else {
                return Reply::err(req.tag, permabi::PM_E_NO_SERVICE);
            };
            match op {
                permabi::PM_OP_MEMFD_RESIZE if me.app_pool == 0 => Err(MemfdRefusal::Args),
                permabi::PM_OP_MEMFD_RESIZE => {
                    state.memfds.resize(ms, me.pid, me.app_pool, req.arg, req.arg2).map(|()| (0, 0))
                }
                permabi::PM_OP_MEMFD_MAP => {
                    let (id, flags, first, va, pages) = permabi::memfd_map_unpack(req.arg, req.arg2);
                    if flags & permabi::PM_MEMFD_MAP_READ == 0 {
                        Err(MemfdRefusal::Args)
                    } else {
                        let write = flags & permabi::PM_MEMFD_MAP_WRITE != 0;
                        let take = flags & permabi::PM_MEMFD_MAP_REF != 0;
                        state.memfds.map(ms, me.pid, me.proc_cap, id, first, pages, va, write, take).map(|()| (0, 0))
                    }
                }
                _ => state.memfds.close(ms, me.pid, req.arg).map(|()| (0, 0)),
            }
        }
    };
    match done {
        Ok((w0, w1)) => Reply::status(req.tag, w0, w1),
        Err(r) => refusal(r),
    }
}

/// The caller's own row (v10): a registered app calls with its pid as
/// its badge.
fn caller_row(registry: &Apps, brand: u64) -> Option<App> {
    registry.by_pid(brand).filter(|a| a.pid == brand)
}

/// Whether the caller reaches `t` for the group calls (v10). An app
/// reaches its realm ([`permabi::pm_same_realm`]); a launcher that is
/// no app (a console, a login) reaches what it launched and the POSIX
/// sessions those started — the console's Ctrl+C to its shell's jobs.
fn reaches(registry: &Apps, brand: u64, me: Option<App>, t: &App) -> bool {
    match me {
        Some(me) => {
            t.pid == me.pid
                || permabi::pm_same_realm(me.auth_session, me.sid, t.auth_session, t.sid)
                || descends(registry, t, me.pid)
        }
        None => t.brand == brand || registry.by_pid(t.sid).is_some_and(|leader| leader.brand == brand),
    }
}

/// `t` was launched by `ancestor` or by one of its descendants: what a
/// process started (a PTY's master its session across `setsid`) it may
/// signal. The launch chain is the brand (a launching app's brand is its
/// pid); bounded against a cycle of reused pids.
fn descends(registry: &Apps, t: &App, ancestor: u64) -> bool {
    let mut brand = t.brand;
    for _ in 0..64 {
        if brand == ancestor {
            return true;
        }
        match registry.by_pid(brand).filter(|p| p.pid == brand) {
            Some(parent) => brand = parent.brand,
            None => return false,
        }
    }
    false
}

/// Ends a living row (v10; killed, or by its own word, v19): the task and its levers go, the
/// row stays a zombie with `word` for its WAIT, the watchers and the
/// parked waiters hear it.
fn end_row<S: LaunchSeam>(state: &mut Perm<'_>, seam: &mut S, app: App, word: u64) -> Result<(), u64> {
    seam.task_destroy(app.proc_cap)?;
    crate::launch::drop_doors(seam, &app);
    if app.fs_session != 0 {
        seam.fs_end_session(app.fs_session);
    }
    if app.app_pool != 0 {
        seam.pool_drop(app.app_pool);
    }
    state.registry.set_exit(app.pid, word);
    state.watches.on_death(app.pid, word);
    let (code, status) = death_event(word);
    tell_parent(state.registry, seam, &app, code, status);
    wake_pid_waiters(state.waits, seam, app.pid);
    orphan_sweep(state, seam, &app);
    if let Some(ps) = seam.pipe_seam() {
        state.pipes.on_death(ps, app.pid);
    }
    if let Some(ms) = seam.memfd_seam() {
        state.memfds.on_death(ms, app.pid);
    }
    net_drop(state.authority.net_door, seam, &app);
    Ok(())
}

/// Whether `app` holds the net plane off the manager's door (its badge
/// there is `nt` + pid, and its sockets are the manager's to end).
fn net_app(door: u64, app: &App) -> bool {
    door != 0 && app.fork_grants & permabi::service_right(permabi::SERVICE_NET).unwrap_or(0) != 0
}

/// v13: a dead app lets go of its sockets (SRV.Net `DROP`; its session
/// ending alone does not end them).
pub(crate) fn net_drop<S: LaunchSeam>(door: u64, seam: &mut S, app: &App) {
    if net_app(door, app) {
        let _ = seam.net_word(door, netsockabi::NS_OP_DROP, app.pid, 0);
    }
}



/// One event to one living row (v10). `SIGKILL` ends it. A program
/// whose runtime reads its door gets the word there; one without a
/// runtime (a native program, or an image that has not started its
/// runtime yet) gets the default action from the manager: an event it
/// was started ignoring drops, a blocked one waits on the door, a
/// terminating one ends it as killed by the event, the rest drop.
fn deliver<S: LaunchSeam>(state: &mut Perm<'_>, seam: &mut S, app: App, sig: u64) -> Result<(), (u64, u64)> {
    if app.exit.is_some() {
        return Err((PM_E_NO_TASK, app.pid));
    }
    if sig == 0 {
        return Ok(());
    }
    if sig == permabi::PM_EV_KILL {
        return end_row(state, seam, app, KILL_WORD).map_err(|d| (PM_E_NO_TASK, d));
    }
    // A continue resumes a stopped app whatever it does with the event
    // (POSIX): the manager records it and tells the launcher; the door
    // word wakes the runtime's stop.
    if sig == permabi::PM_EV_CONTINUE && app.job & permabi::PM_STATE_STOPPED != 0 {
        state.registry.update(app.pid, |a| {
            a.job = permabi::PM_STATE_CONTINUED;
            a.job_reported = false;
        });
        tell_parent(state.registry, seam, &app, permabi::PM_CLD_CONTINUED, permabi::PM_EV_CONTINUE);
        wake_pid_waiters(state.waits, seam, app.pid);
        if app.runtime != 0 {
            return match seam.door_send(app.service, PM_SIGNAL_MARK | sig) {
                Ok(()) => {
                    seam.doorbell(app.proc_cap);
                    Ok(())
                }
                Err(_) => {
                    seam.doorbell(app.proc_cap);
                    Err((PM_E_RESOURCES, 0))
                }
            };
        }
    }
    if app.runtime == 0 {
        let bit = if sig <= 32 { 1u32 << (sig - 1) } else { 0 };
        if app.ignored & bit != 0 {
            return Ok(());
        }
        if app.blocked & bit == 0 {
            return match permabi::pm_default(sig) {
                permabi::PmDefault::Terminate => {
                    let word = permabi::PM_DEATH_EXIT | permabi::PM_EXIT_SIGNALED | sig;
                    end_row(state, seam, app, word).map_err(|d| (PM_E_NO_TASK, d))
                }
                // Stop and continue wait on the door: a runtime that has
                // not started yet carries them out when it does (a native
                // program never reads them).
                permabi::PmDefault::Nothing if (18..=22).contains(&sig) => {
                    let _ = seam.door_send(app.service, PM_SIGNAL_MARK | sig);
                    Ok(())
                }
                permabi::PmDefault::Nothing => Ok(()),
            };
        }
    }
    // The terminal's stops to a member of an orphaned group: the runtime
    // drops them at their default (POSIX), so it is told (bit 8).
    let orphan = if (20..=22).contains(&sig) && state.registry.orphaned(app.pgid) { permabi::PM_SIGNAL_ORPHANED } else { 0 };
    match seam.door_send(app.service, PM_SIGNAL_MARK | sig | orphan) {
        Ok(()) => {
            seam.doorbell(app.proc_cap);
            Ok(())
        }
        // The door is full of undrained signals: ring again, and say
        // this one was not queued.
        Err(PM_E_RESOURCES) => {
            seam.doorbell(app.proc_cap);
            Err((PM_E_RESOURCES, 0))
        }
        Err(detail) => Err((PM_E_NO_TASK, detail)),
    }
}

/// What a `WAIT` with `flags` may answer for `a` (v10): its death word,
/// or a stop or continue not yet reported when the flags ask for it.
fn waitable(a: &App, flags: u64) -> Option<u64> {
    if let Some(word) = a.exit {
        return (flags & permabi::PM_WAIT_FLAG_NO_EXITED == 0).then_some(word);
    }
    if a.job_reported || a.job == 0 {
        return None;
    }
    let stopped = a.job & permabi::PM_STATE_STOPPED != 0;
    let asked = if stopped { permabi::PM_WAIT_FLAG_STOPPED } else { permabi::PM_WAIT_FLAG_CONTINUED };
    (flags & asked != 0).then_some(a.job)
}

/// The child event to the launcher's runtime (v10): `PM_EV_CHILD` with
/// the `CLD_*` code, the status and the pid on its door. A launcher
/// that is no app, has no runtime, or has ended hears nothing (its
/// default for the event is to ignore it).
pub fn tell_parent<S: LaunchSeam>(registry: &Apps, seam: &mut S, child: &App, code: u64, status: u64) {
    if child.fork_pending {
        return;
    }

    let Some(parent) = registry.by_pid(child.brand).filter(|p| p.pid == child.brand) else {
        return;
    };
    if parent.runtime == 0 || parent.exit.is_some() {
        return;
    }
    let word = permabi::pm_child_word(code, status, child.pid);
    // A full door loses the word, not the child: its WAIT still answers.
    let _ = seam.door_send(parent.service, word);
    seam.doorbell(parent.proc_cap);
}

/// The `CLD_*` code and status of a death word (v10).
pub fn death_event(word: u64) -> (u64, u64) {
    let payload = word & permabi::PM_DEATH_MASK;
    if word & permabi::PM_DEATH_FAULT != 0 {
        (permabi::PM_CLD_DUMPED, 11)
    } else if word & permabi::PM_DEATH_KILL != 0 {
        (permabi::PM_CLD_KILLED, 9)
    } else if payload & permabi::PM_EXIT_SIGNALED != 0 && payload & 0x7f != 0 {
        (permabi::PM_CLD_KILLED, payload & 0x7f)
    } else {
        (permabi::PM_CLD_EXITED, payload & 0xff)
    }
}

/// Wakes the parked waits on `pid` and the any-child ones (a stop or
/// continue changes what they may answer).
fn wake_pid_waiters<S: LaunchSeam>(waits: &mut PendingWaits, seam: &mut S, pid: u64) {
    for (wake, badge) in waits.wakees_of(pid) {
        let _ = seam.wake(wake, badge);
        waits.retire(wake);
        let _ = seam.cap_drop(wake);
    }
}

/// After `gone` died or left its group (v10): a group that is orphaned
/// now — its own old group, its children's — and has a stopped member
/// gets SIGHUP, then SIGCONT, on every member (POSIX: nobody is left
/// to continue it).
pub fn orphan_sweep<S: LaunchSeam>(state: &mut Perm<'_>, seam: &mut S, gone: &App) {
    if state.registry.sweeping {
        return;
    }
    state.registry.sweeping = true;
    let mut groups: Vec<u64> = alloc::vec![gone.pgid];
    for kid in state.registry.all().filter(|a| a.brand == gone.pid && a.exit.is_none()) {
        if !groups.contains(&kid.pgid) {
            groups.push(kid.pgid);
        }
    }
    for g in groups {
        let stopped = state.registry.group(g).any(|m| m.exit.is_none() && m.job & permabi::PM_STATE_STOPPED != 0);
        if !stopped || !state.registry.orphaned(g) {
            continue;
        }
        let members: Vec<App> = state.registry.group(g).filter(|m| m.exit.is_none()).collect();
        for m in &members {
            let _ = deliver(state, seam, *m, permabi::PM_EV_HANGUP);
        }
        for m in &members {
            if let Some(now) = state.registry.by_pid(m.pid).filter(|a| a.exit.is_none()) {
                let _ = deliver(state, seam, now, permabi::PM_EV_CONTINUE);
            }
        }
    }
    state.registry.sweeping = false;
}

/// `SETPGID` (v10) under POSIX's rules; `Ok` — the group.
fn setpgid(registry: &mut Apps, me: App, pid: u64, group: u64) -> Result<u64, u64> {
    let pid = if pid == 0 { me.pid } else { pid };
    let t = registry
        .by_pid(pid)
        .filter(|t| t.exit.is_none() && (t.pid == me.pid || t.brand == me.pid))
        .ok_or(PM_E_NO_TASK)?;
    if t.pid != me.pid {
        if t.sid != me.sid {
            return Err(permabi::PM_E_NO_AUTHORITY);
        }
        if t.execd {
            return Err(permabi::PM_E_EXECD);
        }
    }
    if t.pid == t.sid {
        return Err(permabi::PM_E_NO_AUTHORITY); // a session leader stays
    }
    let group = if group == 0 { t.pid } else { group };
    if group != t.pid && !registry.all().any(|a| a.pgid == group && a.sid == me.sid) {
        return Err(permabi::PM_E_NO_AUTHORITY);
    }
    registry.update(t.pid, |a| a.pgid = group);
    Ok(group)
}

/// Serves one request. `brand` is the delivered CALL's word (the
/// registry's key — the identity, never a client-chosen word; an
/// app's PM-session badge is its own pid, the manager's own mint).
pub fn serve<S: LaunchSeam>(state: &mut Perm<'_>, seam: &mut S, req: Request, brand: u64) -> Reply {
    let reply = serve_one(state, seam, req, brand);
    // What a launch conveyed was the source of the child's own caps: the
    // manager keeps none of it, launched or refused.
    if permabi::launch_opcode(req.opcode) || req.opcode == permabi::PM_OP_FORK {
        for cap in req.caps {
            if cap != VOID_CAP {
                let _ = seam.cap_drop(cap);
            }
        }
    }
    state.registry.drop_orphans();
    // The watch plane's delivery rides every pass of the loop: an
    // event a request produced (a kill, an exec) leaves now, an event a
    // full sink held back retries (the keeper never parks on a sink).
    flush_watches(state.watches, seam);
    reply
}

/// Delivers the watch plane's pending events through the seam (the
/// loop's every pass; one compare when nothing is pending).
pub fn flush_watches<S: LaunchSeam>(watches: &mut Watches, seam: &mut S) {
    struct Port<'s, S: LaunchSeam>(&'s mut S);
    impl<S: LaunchSeam> crate::watch::SinkPort for Port<'_, S> {
        fn send(&mut self, sink: u64, word: u64) -> crate::watch::SinkSend {
            self.0.sink_send(sink, word)
        }
        fn release(&mut self, sink: u64) {
            let _ = self.0.cap_drop(sink);
        }
    }
    watches.flush(&mut Port(seam));
}

fn serve_one<S: LaunchSeam>(state: &mut Perm<'_>, seam: &mut S, req: Request, brand: u64) -> Reply {
    if !req.known_opcode() {
        return Reply::err(req.tag, PM_E_BAD_OPCODE);
    }
    match req.opcode {
        PM_OP_ARGV => match state.pending.append(brand, req.arg, req.arg2) {
            // The progress word: the pending blob's new length.
            Ok(len) => Reply::status(req.tag, len as u64, 0),
            Err(detail) => Reply::err_detail(req.tag, PM_E_ARGS, detail as u64),
        },

        permabi::PM_OP_ARGV_RESET => {
            if req.arg != 0 || req.arg2 != 0 || req.caps != [VOID_CAP; 4] {
                for cap in req.caps {
                    if cap != VOID_CAP { let _ = seam.cap_drop(cap); }
                }
                return Reply::err(req.tag, permabi::PM_E_BAD_FLAGS);
            }
            let _ = state.pending.consume(brand);
            Reply::words(req.tag, 0, 0)
        }

        PM_OP_RESPAWN => {
            // Arm the exec relay: the pid the caller's next launch
            // displaces. The authority is the badge — the app itself
            // (its PM badge IS its pid) or the brand that launched.
            match state.registry.resolve_respawn(brand, req.arg) {
                Some(row) if state.pending.arm(brand, req.arg) => {
                    // The armed word: alive (1) + the standing mask.
                    Reply::status(req.tag, 1, row.granted_mask)
                }
                Some(_) => Reply::err_detail(req.tag, PM_E_ARGS, state.pending.len() as u64),
                None => Reply::err_detail(req.tag, PM_E_NO_TASK, req.arg),
            }
        }

        permabi::PM_OP_FORK_STATUS => {
            let Some(child) = state.registry.by_pid(req.arg).filter(|child| child.brand == brand) else {
                return Reply::err(req.tag, PM_E_NO_TASK);
            };
            if child.fork_pending && let Some(death) = child.exit {
                state.registry.remove_by_pid(child.pid);
                return Reply::err_detail(req.tag, PM_E_RESOURCES, death);
            }
            Reply::status(req.tag, u64::from(!child.fork_pending), 0)
        }

        permabi::PM_OP_GETPPID => {
            let parent = caller_row(state.registry, brand)
                .and_then(|child| caller_row(state.registry, child.brand))
                .filter(|parent| parent.exit.is_none())
                .map_or(1, |parent| parent.pid);
            Reply::status(req.tag, parent, 0)
        }

        permabi::PM_OP_FORK => {
            let (blob, displace, withhold, attrs) = state.pending.consume(brand);
            if blob.len() != 16 || displace.is_some() || withhold != 0 || attrs != LaunchAttrs::NONE
                || req.caps[1..].iter().any(|cap| *cap != VOID_CAP)
            {
                return Reply::err(req.tag, PM_E_ARGS);
            }
            let tls = u64::from_le_bytes(blob[..8].try_into().unwrap());
            let flags = u64::from_le_bytes(blob[8..16].try_into().unwrap());
            let user_address = |va| (0x1000..(1u64 << 47)).contains(&va);
            if !user_address(tls) || !user_address(req.arg) || !user_address(req.arg2) ||
                req.arg2 % 16 != 0 || flags > 1
            {
                return Reply::err(req.tag, PM_E_ARGS);
            }
            let Some(parent) = caller_row(state.registry, brand).filter(|app| app.exit.is_none()) else {
                return Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY);
            };
            if parent.runtime != permabi::PM_RUNTIME_POSIX || parent.fs_session == 0
                || parent.app_pool == 0 || parent.granted_mask != parent.fork_grants
                || state.authority.service_ep == 0 || state.authority.death_ep == 0
            {
                return Reply::err(req.tag, permabi::PM_E_FORK_UNSUPPORTED);
            }
            let Some(pid) = state.registry.alloc_pid() else {
                return Reply::err(req.tag, PM_E_TABLE_FULL);
            };
            let pipes: alloc::vec::Vec<_> = state.pipes.inherited(parent.pid).collect();
            let grants: alloc::vec::Vec<_> = pipes.iter()
                .filter_map(|&(id, ends)| state.pipes.grants(id, ends))
                .flatten().collect();
            let child = match crate::launch::fork(
                seam, &state.authority, parent, pid, req.arg, req.arg2, tls, flags & 1 != 0, &grants,
                req.caps[0], state.registry.desk_door(&parent),
            ) {
                Ok(child) => child,
                Err((code, detail)) => return Reply::err_detail(req.tag, code, detail),
            };
            if state.registry.add(child).is_err() {
                crate::launch::rollback_launch(seam, child.proc_cap, child.fs_session, child.app_pool, child.service);
                return Reply::err(req.tag, PM_E_TABLE_FULL);
            }
            if let Some(ps) = seam.pipe_seam() {
                for (id, ends) in pipes {
                    state.pipes.adopt(ps, pid, id, ends);
                }
            }
            // v14: the child holds the parent's objects (its descriptions
            // and mappings are copies; it maps them again itself).
            state.memfds.fork(parent.pid, pid);
            Reply::status(req.tag, pid, child.granted_mask)
        }

        op if permabi::launch_opcode(op) => {
            // The conveyor consumes whole: the blob and the armed
            // respawn word, success or refusal (a retry re-sends).
            let (blob, displace, withhold, attrs) = state.pending.consume(brand);
            // A program launching a program (B.3): the caller is a
            // registered app (its PM badge IS its pid). A void `fs` and
            // purse take its own FS session and pool, so the child runs
            // in the caller's session (the same user, namespace and
            // labels) and bills the caller's memory; the child's
            // services never exceed the caller's.
            let parent = state.registry.by_pid(brand).filter(|p| p.pid == brand && p.exit.is_none());
            // v17: the login screen's word alone, a launch of its own.
            if req.opcode == permabi::PM_OP_LAUNCH_DESKTOP
                && (brand != permabi::PM_SERVICE_BRAND || displace.is_some() || req.caps.contains(&VOID_CAP))
            {
                return Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY);
            }
            let mut req = req;
            let mut limits = Limits { ceiling: u64::MAX, withhold, ..Limits::NONE };
            // v11: the pipe ends the child gets — still the caller's to give.
            let mut at = 0;
            for (id, ends) in attrs.passes() {
                let grants = state.pipes.grants(id, ends).filter(|_| state.pipes.holds(brand, id, ends));
                let Some(grants) = grants else {
                    return Reply::err_detail(req.tag, permabi::PM_E_NO_AUTHORITY, id);
                };
                for g in grants {
                    limits.fd_grants[at] = Some(g);
                    at += 1;
                }
            }
            // v12: the caller's files the child gets (srv-fs GIVE).
            limits.files = attrs.files;
            limits.nfiles = attrs.nfiles;
            // v18: the only directories the child sees (srv-fs SCOPE).
            limits.scopes = attrs.scopes;
            limits.nscopes = attrs.nscopes;
            // v13: the caller's sockets the child gets (SRV.Net GIVE); a
            // net app's respawn keeps them instead (KEEP).
            limits.socks = attrs.socks;
            limits.nsocks = attrs.nsocks;
            limits.move_locks = displace.is_some();
            if let Some(pid) = displace {
                let old = state.registry.by_pid(pid);
                limits.keep_socks = old.is_some_and(|o| net_app(state.authority.net_door, &o));
                if !limits.keep_socks {
                    limits.nsocks = 0;
                }
            }
            if let Some(p) = parent {
                // No purse: the program's own launch. The caps arrive
                // packed (a train has no gaps): a console launch's
                // sender is the first, nothing else rides.
                if req.caps[1] == VOID_CAP {
                    let console = permabi::console_launch(req.opcode);
                    if p.fs_session == 0 || p.app_pool == 0 || (!console && req.caps[0] != VOID_CAP) {
                        return Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY);
                    }
                    if console {
                        req.caps[2] = req.caps[0];
                    }
                    req.caps[0] = p.fs_session;
                    req.caps[1] = p.app_pool;
                    limits.keep_pool = displace.is_some();
                }
                limits.own_pages = p.desktop == p.pid;
                limits.ceiling = p.granted_mask;
                limits.desk_door = state.registry.desk_door(&p);
            }
            // v10: the group and session the child starts in — its
            // launcher's, unless the attributes say otherwise; a launcher
            // that is no app starts a session. A group named must be
            // one of the launcher's session; checked before the launch.
            if attrs.setsid && attrs.pgroup.is_some() {
                return Reply::err(req.tag, PM_E_ARGS);
            }
            let inherited = parent.map(|p| (p.pgid, p.sid));
            if let Some(g) = attrs.pgroup.filter(|g| *g != 0) {
                let ok = inherited.is_some_and(|(_, sid)| state.registry.all().any(|a| a.pgid == g && a.sid == sid));
                if !ok {
                    return Reply::err_detail(req.tag, permabi::PM_E_NO_AUTHORITY, g);
                }
            }
            // The respawn's standing row (the authority word the
            // dispatcher re-checks at the arm, re-checked here: the
            // row may have died between the arm and the launch).
            let old_row = displace.and_then(|pid| state.registry.resolve_respawn(brand, pid));
            if displace.is_some() && old_row.is_none() {
                return Reply::err_detail(req.tag, PM_E_NO_TASK, displace.unwrap_or(0));
            }
            // The relay's own exit must die quietly: re-badge the OLD
            // ctx's death word to the suppression bit BEFORE the
            // replacement exists (the old ctx's word is the row's
            // continuation, never a death).
            // The pid: the respawn's standing word, or a fresh one
            // from the manager's own counter (never a cap-slot index).
            let pid = match old_row {
                Some(old) => old.pid,
                None => match state.registry.alloc_pid() {
                    Some(pid) => pid,
                    None => return Reply::err(req.tag, PM_E_TABLE_FULL),
                },
            };
            if let Some(old) = old_row {
                let _ = seam.watch_ctx(
                    old.proc_cap,
                    state.authority.death_ep,
                    old.pid | PM_DEATH_SUPPRESS,
                );
            }
            let launched = match launch(
                seam,
                &state.authority,
                &req,
                brand,
                &blob,
                pid,
                state.gate,
                limits,
            ) {
                Ok(mut launched) => {
                    let (pgid, sid) = match (attrs.setsid, attrs.pgroup, inherited) {
                        (false, Some(0), Some((_, sid))) => (pid, sid),
                        (false, Some(g), Some((_, sid))) => (g, sid),
                        (false, None, Some(both)) => both,
                        _ => (pid, pid),
                    };
                    let signals = attrs.signals.unwrap_or(0);
                    launched.app.pgid = pgid;
                    launched.app.sid = sid;
                    if let Some(p) = parent {
                        launched.app.desktop = p.desktop;
                    }
                    launched.app.ignored = signals as u32;
                    launched.app.blocked = (signals >> 32) as u32;
                    // Without fork every child is a new image: POSIX's
                    // "has exec'd" — the launcher sets its group through
                    // the attributes, not `setpgid`.
                    launched.app.execd = true;
                    // v14: the objects handed on (an execve keeps only them).
                    if old_row.is_some() {
                        if let Some(ms) = seam.memfd_seam() {
                            state.memfds.on_exec(ms, pid, attrs.memfds());
                        }
                    } else {
                        for &id in attrs.memfds() {
                            if state.memfds.holds(brand, id) {
                                state.memfds.adopt(pid, id);
                            }
                        }
                    }
                    if let Some(ps) = seam.pipe_seam() {
                        if old_row.is_some() {
                            // execve: the same pid keeps what it handed on.
                            let keep: alloc::vec::Vec<(u64, u64)> = attrs.passes().collect();
                            state.pipes.on_exec(ps, pid, &keep);
                        } else {
                            for (id, ends) in attrs.passes() {
                                state.pipes.adopt(ps, pid, id, ends);
                            }
                        }
                    }
                    launched
                }
                Err((code, detail)) => {
                    // The sockets a refused launch gave go back (the
                    // launch may have failed after its GIVEs).
                    if limits.nsocks != 0 && !limits.keep_socks {
                        let _ = seam.net_word(state.authority.net_door, netsockabi::NS_OP_DROP, pid, 0);
                    }
                    // A refused respawn: the row keeps running — the
                    // bind's suppression must come OFF (the old ctx's
                    // eventual death is a death again, the honest
                    // `execve` failure word: the caller keeps running).
                    if let Some(old) = old_row {
                        let _ = seam.watch_ctx(old.proc_cap, state.authority.death_ep, old.pid);
                    }
                    return Reply::err_detail(req.tag, code, detail);
                }
            };
            if let Some(old) = old_row {
                // The respawn's whole registry word: the row continues
                // under the replacement (the pid and brand survive the
                // swap; the levers move; the death word resets).
                return match state.registry.rekey(old.task_id, launched.app) {
                    Some(row) => {
                        // The watch plane: the old image is gone under
                        // the same pid — its sessions end (the exec
                        // event), its unredeemed tickets retire.
                        state.watches.on_exec(row.pid);
                        // The displaced image's levers: still the
                        // manager's caps, released at its relay exit
                        // (the suppressed death word) — a full store
                        // releases the channel now (the old task holds
                        // its own end; the proc cap waits for nobody).
                        let gone = Retired {
                            pid: old.pid,
                            proc_cap: old.proc_cap,
                            service: old.service,
                            fs_session: old.fs_session,
                            app_pool: if limits.keep_pool { 0 } else { old.app_pool },
                        };
                        if !state.registry.retire(gone) {
                            let _ = seam.cap_drop(old.service);
                            if old.fs_session != 0 {
                                seam.fs_end_session(old.fs_session);
                            }
                            if gone.app_pool != 0 {
                                seam.pool_drop(gone.app_pool);
                            }
                        }
                        Reply::launched(
                        req.tag,
                        row.pid,
                        launched.app.granted_mask,
                        launched.launcher_proc,
                    )
                    }
                    None => {
                        // The old row vanished mid-flight (a concurrent
                        // reap — the single loop's own impossibility,
                        // answered loudly): destroy the replacement.
                        launched.abort(seam);
                        Reply::err(req.tag, PM_E_NO_TASK)
                    }
                };
            }
            match state.registry.add(launched.app) {
                Ok(()) => Reply::launched(
                    req.tag,
                    launched.app.pid,
                    launched.app.granted_mask,
                    launched.launcher_proc,
                ),
                Err(_) => {
                    // Registered nowhere: the app would run untracked
                    // (a KILL could not name it, the exit's reap
                    // could not find it). Destroy it — the honest
                    // refusal — and say so.
                    launched.abort(seam);
                    Reply::err(req.tag, PM_E_TABLE_FULL)
                }
            }
        }

        PM_OP_KILL => match state.registry.resolve(brand, req.arg) {
            // v10: the killed row stays a zombie with the kill word —
            // the parent's WAIT reaps it as killed by SIGKILL (POSIX's
            // `waitpid` after `kill`), the parked waiters wake to it.
            Some(app) if app.exit.is_none() => match end_row(state, seam, app, KILL_WORD) {
                Ok(()) => Reply::killed(req.tag),
                Err(detail) => Reply::err_detail(req.tag, PM_E_NO_TASK, detail),
            },
            // Preserve the death word until WAIT, including the race
            // where the child exits just before a parent's kill.
            Some(_) => Reply::killed(req.tag),
            None => Reply::err_detail(req.tag, PM_E_NO_TASK, req.arg),
        },

        permabi::PM_OP_EXIT => match caller_row(state.registry, brand) {
            Some(app) if app.exit.is_none() => {
                match end_row(state, seam, app, permabi::PM_DEATH_EXIT | req.arg & 0xFF) {
                    Ok(()) => Reply::killed(req.tag),
                    Err(detail) => Reply::err_detail(req.tag, PM_E_NO_TASK, detail),
                }
            }
            Some(_) => Reply::killed(req.tag),
            None => Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY),
        },

        PM_OP_SIGNAL if req.arg2 & permabi::PM_SIGNAL_GROUP != 0 => {
            // v10: a group (0 — the caller's own; PM_GROUP_ALL — every
            // process the caller reaches but itself). Members the caller
            // does not reach are skipped; the count comes back.
            let sig = req.arg2 & 0x7F;
            let me = caller_row(state.registry, brand);
            let group = match (req.arg, me) {
                (0, Some(me)) => me.pgid,
                (0, None) => return Reply::err(req.tag, PM_E_NO_TASK),
                (g, _) => g,
            };
            let members: Vec<App> = state
                .registry
                .all()
                .filter(|a| {
                    if group == permabi::PM_GROUP_ALL {
                        me.map_or(true, |me| a.pid != me.pid)
                    } else {
                        a.pgid == group
                    }
                })
                .collect();
            let (mut sent, mut denied, mut failed) = (0u64, 0u64, None);
            for app in &members {
                if !reaches(state.registry, brand, me, app) {
                    denied += 1;
                    continue;
                }
                if app.exit.is_some() {
                    sent += 1; // a zombie member: nothing left to do
                    continue;
                }
                match deliver(state, seam, *app, sig) {
                    Ok(()) => sent += 1,
                    Err(e) => failed = Some(e),
                }
            }
            match (sent, denied, failed) {
                (0, 0, None) => Reply::err_detail(req.tag, PM_E_NO_TASK, req.arg),
                (0, _, Some((code, detail))) => Reply::err_detail(req.tag, code, detail),
                (0, _, None) => Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY),
                (n, _, _) => Reply::words(req.tag, n, 0),
            }
        }

        PM_OP_SIGNAL => {
            // The cross-process signal word (v3): the delivery is a
            // door word onto the target's OWN service channel — the
            // channel the pid names, the manager's own mint (the app's
            // libposix drains the door at its poll points and the
            // broker lands the signal). `sig == 0` is the existence
            // probe; `SIGKILL` ends the row (a zombie with the kill
            // word); a program whose runtime reads no events gets the
            // event's default action from the manager (v10, see
            // [`deliver`]). The registry is brand-scoped as ever (a
            // session signals the apps it launched — the pid alone is
            // not authority).
            //
            // v8 (2026-12-12): a conveyed proc reference in caps[0] IS
            // the authority — the cross-box word. CAP_SAME against each
            // row's lever finds the target regardless of brand (the pid
            // argument is then only the refusal's detail). The
            // reference is spent by the attempt, match or no match (the
            // ticket discipline: one conveyance, one signal — a repeat
            // signal conveys a fresh reference).
            let sig = req.arg2 & 0x7F;
            let target = if req.caps[0] != VOID_CAP {
                let conveyed = req.caps[0];
                let mut found = None;
                let mut cursor = 0;
                while let Some((app, next)) = state.registry.walk(cursor) {
                    if seam.proc_same(conveyed, app.proc_cap) {
                        found = Some(app);
                        break;
                    }
                    cursor = next;
                }
                let _ = seam.cap_drop(conveyed);
                found
            } else {
                state.registry.resolve(brand, req.arg)
            };
            match target {
                Some(_app) if sig == 0 => Reply::killed(req.tag),
                Some(app) => match deliver(state, seam, app, sig) {
                    Ok(()) => Reply::killed(req.tag),
                    Err((code, detail)) => Reply::err_detail(req.tag, code, detail),
                },
                None => Reply::err_detail(req.tag, PM_E_NO_TASK, req.arg),
            }
        }

        permabi::PM_OP_PIPE_CREATE | permabi::PM_OP_PIPE_CAPS | permabi::PM_OP_PIPE_CLOSE | permabi::PM_OP_PIPE_PASS => {
            pipe_op(state, seam, &req, brand)
        }
        permabi::PM_OP_FILE_PASS => {
            if caller_row(state.registry, brand).filter(|a| a.exit.is_none()).is_none() {
                Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY)
            } else if state.pending.pass_file(brand, req.arg) {
                Reply::words(req.tag, 0, 0)
            } else {
                Reply::err_detail(req.tag, PM_E_ARGS, req.arg)
            }
        }
        permabi::PM_OP_MEMFD_CREATE | permabi::PM_OP_MEMFD_RESIZE | permabi::PM_OP_MEMFD_SIZE
        | permabi::PM_OP_MEMFD_MAP | permabi::PM_OP_MEMFD_CLOSE | permabi::PM_OP_MEMFD_PASS => {
            memfd_op(state, seam, &req, brand)
        }
        permabi::PM_OP_SOCK_PASS => {
            let me = caller_row(state.registry, brand).filter(|a| a.exit.is_none());
            if me.is_none() {
                Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY)
            } else if !me.is_some_and(|a| net_app(state.authority.net_door, &a)) {
                // No net plane, or one the launcher conveyed (its sockets
                // are not under the caller's own badge): they stay.
                Reply::err(req.tag, permabi::PM_E_NO_SERVICE)
            } else if state.pending.pass_sock(brand, req.arg) {
                Reply::words(req.tag, 0, 0)
            } else {
                Reply::err_detail(req.tag, PM_E_ARGS, req.arg)
            }
        }
        permabi::PM_OP_LAUNCH_ATTR => {
            if state.pending.attr(brand, req.arg, req.arg2) {
                Reply::words(req.tag, 0, 0)
            } else {
                Reply::err_detail(req.tag, PM_E_ARGS, req.arg)
            }
        }

        permabi::PM_OP_RUNTIME => match caller_row(state.registry, brand) {
            Some(me) if req.arg == permabi::PM_RUNTIME_POSIX => {
                state.registry.update(me.pid, |a| {
                    a.runtime = req.arg;
                    a.fork_pending = false;
                });
                Reply::words(req.tag, 0, 0)
            }
            Some(_) => Reply::err_detail(req.tag, PM_E_ARGS, req.arg),
            None => Reply::err(req.tag, PM_E_NO_TASK),
        },

        permabi::PM_OP_SETPGID => {
            let Some(me) = caller_row(state.registry, brand) else {
                return Reply::err(req.tag, PM_E_NO_TASK);
            };
            let target = state.registry.by_pid(if req.arg == 0 { me.pid } else { req.arg });
            match setpgid(state.registry, me, req.arg, req.arg2) {
                Ok(group) => {
                    if let Some(t) = target {
                        orphan_sweep(state, seam, &t);
                    }
                    Reply::words(req.tag, group, 0)
                }
                Err(code) => Reply::err_detail(req.tag, code, req.arg),
            }
        }

        permabi::PM_OP_SETSID => {
            let Some(me) = caller_row(state.registry, brand) else {
                return Reply::err(req.tag, PM_E_NO_TASK);
            };
            // A group leader may not: its group would straddle sessions.
            if state.registry.all().any(|a| a.pgid == me.pid) {
                return Reply::err(req.tag, permabi::PM_E_NO_AUTHORITY);
            }
            state.registry.update(me.pid, |a| {
                a.pgid = me.pid;
                a.sid = me.pid;
            });
            orphan_sweep(state, seam, &me);
            Reply::words(req.tag, me.pid, 0)
        }

        permabi::PM_OP_GETPGID => {
            let me = caller_row(state.registry, brand);
            let pid = match (req.arg, me) {
                (0, Some(me)) => me.pid,
                (0, None) => return Reply::err(req.tag, PM_E_NO_TASK),
                (pid, _) => pid,
            };
            match state.registry.by_pid(pid) {
                Some(t) if me.map_or(false, |me| me.pid == t.pid) || reaches(state.registry, brand, me, &t) => {
                    Reply::words(req.tag, if req.arg2 == 1 { t.sid } else { t.pgid }, 0)
                }
                _ => Reply::err_detail(req.tag, PM_E_NO_TASK, req.arg),
            }
        }

        // The process view (v7): every client lists, read-only.
        permabi::PM_OP_LIST => match state.registry.walk(req.arg as usize) {
            Some((app, next)) => {
                let mut word1 = next as u64 & 0xFFFF_FFFF;
                if app.exit.is_none() {
                    word1 |= permabi::PM_LIST_ALIVE;
                }
                if app.brand == brand {
                    word1 |= permabi::PM_LIST_MINE;
                }
                Reply::words(req.tag, app.pid, word1)
            }
            None => Reply::words(req.tag, 0, 0),
        },
        permabi::PM_OP_NARROW if req.arg2 != 0 => Reply::err_detail(req.tag, PM_E_ARGS, req.arg2),
        permabi::PM_OP_NARROW => {
            if state.pending.narrow(brand, req.arg) {
                Reply::status(req.tag, req.arg, 0)
            } else {
                Reply::err_detail(req.tag, PM_E_ARGS, state.pending.len() as u64)
            }
        }

        permabi::PM_OP_INFO => match state.registry.by_pid(req.arg) {
            Some(app) if req.arg2 == permabi::PM_INFO_CPU => {
                let ticks = if app.exit.is_none() { seam.cpu_time(app.proc_cap) } else { 0 };
                Reply::words(req.tag, ticks, app.granted_mask)
            }
            Some(app) if req.arg2 == permabi::PM_INFO_NAME => Reply::words(
                req.tag,
                u64::from_le_bytes(app.name[..8].try_into().unwrap()),
                u64::from_le_bytes(app.name[8..].try_into().unwrap()),
            ),
            Some(_) => Reply::err(req.tag, permabi::PM_E_BAD_FLAGS),
            None => Reply::err_detail(req.tag, PM_E_NO_TASK, req.arg),
        },

        PM_OP_STATUS => match state.registry.resolve(brand, req.arg) {
            // The liveness word: alive while the row holds no death
            // word (a zombie answers dead — the books' own truth).
            Some(app) => Reply::status(req.tag, u64::from(app.exit.is_none()), app.granted_mask),
            None => Reply::err_detail(req.tag, PM_E_NO_TASK, req.arg),
        },

        PM_OP_WAIT => {
            // The death relay. `pid = 0` names any child of the brand
            // (POSIX's any-child word), the GROUP bit a group of them
            // (v10; 0 — the caller's own group: only the manager knows
            // who is in a group, a child may have moved itself); a named
            // pid must be the brand's own. A zombie answers its death
            // word and retires (KEEP: stays); with STOPPED/CONTINUED a
            // child stopped or continued since it was last reported
            // answers that and stays (v10). The server NEVER parks on its
            // own loop — the park is the CALLER's word: the v3 `PARK`
            // bit with a conveyed wake handle registers the wait (the
            // manager's death, stop and continue words wake it; the
            // re-poll answers), `PM_WAIT_PARKED` says it registered.
            let flags = req.arg2;
            let drop_wake = |seam: &mut S| {
                if req.caps[0] != VOID_CAP {
                    let _ = seam.cap_drop(req.caps[0]);
                }
            };
            let group = if flags & permabi::PM_WAIT_FLAG_GROUP != 0 {
                match (req.arg, caller_row(state.registry, brand)) {
                    (0, Some(me)) => Some(me.pgid),
                    (0, None) => {
                        drop_wake(seam);
                        return Reply::err(req.tag, PM_E_NO_TASK);
                    }
                    (g, _) => Some(g),
                }
            } else {
                None
            };
            let in_scope = |a: &App| {
                a.brand == brand
                    && a.pid != brand
                    && match group {
                        Some(g) => a.pgid == g,
                        None => req.arg == 0 || a.pid == req.arg,
                    }
            };
            // Only a live child can produce a new event. An exited
            // child excluded by NO_EXITED must not keep this wait open.
            let mut live = false;
            let mut found = None;
            for a in state.registry.all() {
                if !in_scope(&a) {
                    continue;
                }
                live |= a.exit.is_none();
                if let Some(word) = waitable(&a, flags) {
                    found = Some((a, word));
                    break;
                }
            }
            if let Some((app, word)) = found {
                if flags & permabi::PM_WAIT_FLAG_KEEP == 0 {
                    if app.exit.is_some() {
                        state.registry.remove_by_pid(app.pid);
                    } else {
                        state.registry.update(app.pid, |a| a.job_reported = true);
                    }
                }
                drop_wake(seam);
                // An any-child or group wait answers the pid (v10); a
                // named one keeps the plain 1.
                let who = if req.arg == 0 || group.is_some() { app.pid } else { 1 };
                return Reply::waited(req.tag, who, word);
            }
            if !live && (req.arg != 0 || group.is_some() || flags & permabi::PM_WAIT_FLAG_NO_EXITED != 0) {
                drop_wake(seam);
                return Reply::err_detail(req.tag, PM_E_NO_TASK, req.arg);
            }
            // The child lives: the park registration when the wake
            // handle rode the request — else the poll word. A group
            // wait parks on any child's word.
            let _ = flags & PM_WAIT_FLAG_NOHANG;
            let parked = flags & PM_WAIT_FLAG_PARK != 0 && req.caps[0] != VOID_CAP && live;
            let key = if group.is_some() { 0 } else { req.arg };
            match parked.then(|| state.waits.register(brand, key, req.caps[0])) {
                Some(Ok(old)) => {
                    if let Some(old) = old {
                        let _ = seam.cap_drop(old);
                    }
                    Reply::waited(req.tag, 0, PM_WAIT_PARKED)
                }
                Some(Err(())) => {
                    let _ = seam.cap_drop(req.caps[0]);
                    Reply::waited(req.tag, 0, 0)
                }
                None => {
                    drop_wake(seam);
                    Reply::waited(req.tag, 0, 0)
                }
            }
        }

        permabi::PM_OP_STOPPED => match caller_row(state.registry, brand) {
            Some(me) if (1..=31).contains(&req.arg) && me.exit.is_none() => {
                state.registry.update(me.pid, |a| {
                    a.job = permabi::PM_STATE_STOPPED | req.arg;
                    a.job_reported = false;
                });
                tell_parent(state.registry, seam, &me, permabi::PM_CLD_STOPPED, req.arg);
                wake_pid_waiters(state.waits, seam, me.pid);
                // The main thread, if another one stopped the process:
                // its upcall waits for the continue (the runtime's hold).
                seam.doorbell(me.proc_cap);
                Reply::words(req.tag, 0, 0)
            }
            Some(_) => Reply::err_detail(req.tag, PM_E_ARGS, req.arg),
            None => Reply::err(req.tag, PM_E_NO_TASK),
        },

        PM_OP_WATCH_TICKET => {
            // The caller's consent to be watched: the badge IS the pid
            // of an app (the RESPAWN authority's own word); a caller
            // that is no live app has nothing to consent for.
            match state.registry.by_pid(brand) {
                Some(app) if app.exit.is_none() => {}
                _ => return Reply::err_detail(req.tag, PM_E_NO_TASK, brand),
            }
            let id = match state.watches.issue(brand) {
                Ok(id) => id,
                Err(_) => return Reply::err(req.tag, PM_E_TABLE_FULL),
            };
            match seam.ticket_mint(id) {
                Ok(cap) => Reply::ticket(req.tag, brand, cap),
                Err(detail) => {
                    state.watches.cancel(id);
                    Reply::err_detail(req.tag, PM_E_RESOURCES, detail)
                }
            }
        }

        PM_OP_WATCH => {
            // A class server redeems its client's ticket. Every conveyed
            // cap is spent or released on every path (the hygiene word).
            let (ticket, sink) = (req.caps[0], req.caps[1]);
            let refuse = |seam: &mut S, status: u64, detail: u64| {
                if sink != VOID_CAP {
                    let _ = seam.cap_drop(sink);
                }
                Reply::err_detail(req.tag, status, detail)
            };
            if req.arg != 0 {
                // QUIESCE is tier H's word (DRIVER-MODEL §4.1): refused
                // in v6 — a silent accept would promise a stop it never
                // gives. The ticket stays the caller's to retry with.
                if ticket != VOID_CAP {
                    let _ = seam.cap_drop(ticket);
                }
                return refuse(seam, PM_E_BAD_FLAGS, req.arg);
            }
            if ticket == VOID_CAP || sink == VOID_CAP {
                if ticket != VOID_CAP {
                    let _ = seam.cap_drop(ticket);
                }
                return refuse(seam, PM_E_BAD_TICKET, 0);
            }
            // Genuine (a reference to OUR anchor) or nothing; the
            // reference is spent either way.
            let Some(id) = seam.ticket_check(ticket) else {
                return refuse(seam, PM_E_BAD_TICKET, 1);
            };
            let pid = match state.watches.redeem(id) {
                Ok(pid) => pid,
                Err(_) => return refuse(seam, PM_E_BAD_TICKET, 2),
            };
            // The issuer may have died between the issue and now (its
            // tickets retire at the death — redeem would have refused);
            // a zombie row is still no client.
            match state.registry.by_pid(pid) {
                Some(app) if app.exit.is_none() => {}
                _ => return refuse(seam, PM_E_NO_TASK, pid),
            }
            let Some(badge) = seam.sink_badge(sink) else {
                return refuse(seam, PM_E_BAD_TICKET, 3);
            };
            match state.watches.add(pid, brand, sink, badge) {
                Ok(watch) => Reply::watching(req.tag, pid, watch),
                Err(WatchRefusal::BadSink) => refuse(seam, PM_E_BAD_TICKET, 4),
                Err(_) => refuse(seam, PM_E_TABLE_FULL, 0),
            }
        }

        PM_OP_UNWATCH => match state.watches.remove(brand, req.arg) {
            Ok(sink) => {
                let _ = seam.cap_drop(sink);
                Reply::killed(req.tag)
            }
            Err(_) => Reply::err_detail(req.tag, PM_E_NO_TASK, req.arg),
        },

        _ => Reply::err(req.tag, PM_E_BAD_OPCODE),
    }
}

#[cfg(test)]
mod tests {
    /// 2026-12-08: an event loop re-arms its wait after every wake — the
    /// same (brand, pid) replaces its row and hands the old wake back.
    #[test]
    fn re_arming_a_wait_replaces_its_row() {
        let mut w = super::PendingWaits::new();
        assert_eq!(w.register(0xAA, 7, 0x51), Ok(None));
        assert_eq!(w.register(0xAA, 7, 0x52), Ok(Some(0x51)), "the old wake is the caller's to drop");
        assert_eq!(w.wakees_of(7), alloc::vec![(0x52, 7)], "one row, the newest wake");
        for i in 1..super::WAITS_MAX as u64 {
            assert_eq!(w.register(0xBB, 100 + i, i), Ok(None));
        }
        assert_eq!(w.register(0xCC, 1, 1), Err(()), "a full table refuses");
    }

    extern crate std;

    use super::*;
    use crate::launch::LoadRefusal;
    use permabi::{PM_OK, PM_OP_LAUNCH};
    use permgate::{Admit, LocalGate};
    use std::vec;
    use std::vec::Vec;

    /// The scripted launch seam: every effect recorded, the world
    /// answered by tables.
    struct FakeSeam {
        /// The sidecar's bytes keyed by handle.
        files: Vec<(u64, Vec<u8>)>,
        /// Manifest forks by image handle.
        forks: Vec<(u64, Vec<u8>)>,
        /// The image digest keyed by handle (the load's view).
        images: Vec<(u64, [u8; 32])>,
        /// The load's raw refusal (if any).
        load_refused: Option<u64>,
        fail_step: Option<&'static str>,
        /// The mint counter (the cap ids the fake hands out).
        next_cap: u64,
        /// The effect log (the order pin).
        log: Vec<&'static str>,
        /// The baked birth blobs (receiver, bytes).
        baked: Vec<(u64, Vec<u8>)>,
        /// The ctx binds (task, badge) — the watch_ctx word.
        binds: Vec<(u64, u64)>,
        /// The door words SENT (the v3 signal word's log).
        doors: Vec<(u64, u64)>,
        /// The wakes DRIVEN (the v3 park word's log).
        wakes: Vec<(u64, u64)>,
        /// The dropped conveyed caps (the hygiene word's log).
        drops: Vec<u64>,
        /// The watch plane: tickets minted off the anchor (cap → id).
        tickets: Vec<(u64, u64)>,
        /// The v8 signal plane: armed proc references (conveyed cap →
        /// the manager's lever it names).
        proc_refs: Vec<(u64, u64)>,
        /// Sinks the fake knows (cap → kernel badge).
        sinks: Vec<(u64, u64)>,
        /// Events sent on sinks (sink, word).
        events: Vec<(u64, u64)>,
        /// The handle quotas the FS clones were asked for.
        fs_quotas: Vec<u32>,
        /// And what else they were asked to be (`FS_CLONE_*`).
        fs_flags: Vec<u64>,
        user_rights: Result<Option<u64>, u64>,
        /// The senders the programs got: whose, and under which badge.
        granted: Vec<(u64, u64)>,
        /// Manifest `<lib name="..." pin="..."/>` rows forwarded to `load_suspended`.
        seen_libs: Vec<crate::manifest::LibPin>,
        app_pool: Option<u64>,
        stack_reserves: Vec<(u64, u64, u64)>,
        /// The session an FS clone answers (`None` — no clone).
        fs_clone: Option<u64>,
        /// The sessions cloned from and the pools split (the source words).
        cloned_from: Vec<u64>,
        /// `fs_give` calls: (source, target brand, handles).
        gives: Vec<(u64, u64, Vec<u64>)>,
        /// `fs_scope` calls: (source, target, directories).
        scopes: Vec<(u64, u64, Vec<(u64, bool)>)>,
        lock_moves: Vec<(u64, u64, bool)>,
        give_refusal: Option<u64>,
        /// `net_word` calls: (door, op, a0, a1).
        nets: Vec<(u64, u64, u64, u64)>,
        /// v14: frames drawn (pool, order) and mapped (proc, frame, first, pages, va).
        memfd_frames: Vec<(u64, u32)>,
        memfd_maps: Vec<(u64, u64, u64, u64, u64)>,
        memfd_freed: Vec<u64>,
        /// What SRV.Net answers a GIVE.
        net_refusal: Option<u64>,
        split_from: Vec<u64>,
        /// The console senders granted (sender, role).
        consoles: Vec<(u64, u64)>,
        /// v17: the last split was a desktop's; the senders of a desktop's
        /// door (door, brand) and the login screen's doors granted.
        split_most: usize,
        split_own: bool,
        /// The pools dropped, and the programs held to less than theirs.
        pool_drops: Vec<u64>,
        memory_limits: Vec<(u64, usize)>,
        desk_senders: Vec<(u64, u64)>,
        desk_services: Vec<u64>,
    }

    impl FakeSeam {
        fn new() -> Self {
            Self {
                files: Vec::new(),
                forks: Vec::new(),
                images: Vec::new(),
                load_refused: None,
                fail_step: None,
                next_cap: 0x100,
                log: Vec::new(),
                baked: Vec::new(),
                binds: Vec::new(),
                doors: Vec::new(),
                wakes: Vec::new(),
                drops: Vec::new(),
                tickets: Vec::new(),
                proc_refs: Vec::new(),
                sinks: Vec::new(),
                events: Vec::new(),
                fs_quotas: Vec::new(),
                fs_flags: Vec::new(),
                user_rights: Ok(None),
                granted: Vec::new(),
                seen_libs: Vec::new(),
                app_pool: None,
                stack_reserves: Vec::new(),
                fs_clone: None,
                cloned_from: Vec::new(),
                gives: Vec::new(),
                scopes: Vec::new(),
                lock_moves: Vec::new(),
                nets: Vec::new(),
                memfd_frames: Vec::new(),
                memfd_maps: Vec::new(),
                memfd_freed: Vec::new(),
                net_refusal: None,
                give_refusal: None,
                split_from: Vec::new(),
                consoles: Vec::new(),
                split_most: 0,
                split_own: false,
                pool_drops: Vec::new(),
                memory_limits: Vec::new(),
                desk_senders: Vec::new(),
                desk_services: Vec::new(),
            }
        }
    }

    impl crate::memfds::MemfdSeam for FakeSeam {
        fn memfd_alloc(&mut self, pool: u64, order: u32) -> Result<u64, u64> {
            self.memfd_frames.push((pool, order));
            Ok(0x5000 + self.memfd_frames.len() as u64)
        }
        fn memfd_free(&mut self, frame: u64) {
            self.memfd_freed.push(frame);
        }
        fn memfd_map(&mut self, proc: u64, frame: u64, first: u64, pages: u64, va: u64, _write: bool) -> Result<(), u64> {
            self.memfd_maps.push((proc, frame, first, pages, va));
            Ok(())
        }
    }

    impl LaunchSeam for FakeSeam {
        fn memfd_seam(&mut self) -> Option<&mut dyn crate::memfds::MemfdSeam> {
            Some(self)
        }
        fn console_grant(&mut self, _receiver: u64, sender: u64, role: u64) -> Result<(), u64> {
            self.consoles.push((sender, role));
            Ok(())
        }
        fn desk_sender_grant(&mut self, _receiver: u64, door: u64, brand: u64) -> Result<u64, u64> {
            self.desk_senders.push((door, brand));
            Ok(0)
        }
        fn desk_service_grant(&mut self, _receiver: u64, sender: u64) -> Result<(), u64> {
            if self.fail_step == Some("desk") {
                return Err(77);
            }
            self.desk_services.push(sender);
            Ok(())
        }
        fn fork_space(&mut self, _source: u64, _pool: u64, _linked: bool) -> Result<u64, (u64, u64)> {
            Ok(0x40)
        }
        fn fork_fs(&mut self, _source: u64) -> Result<u64, u64> {
            Ok(0x810)
        }
        fn fork_start(
            &mut self, _proc: u64, _entry: u64, _frame: u64, _tls: u64, _death: u64, _pid: u64,
        ) -> Result<(), u64> {
            Ok(())
        }
        fn pool_split(&mut self, parent_pool: u64, most: usize, own: bool) -> Option<u64> {
            self.split_from.push(parent_pool);
            self.split_most = most;
            self.split_own = own;
            self.app_pool
        }
        fn pool_drop(&mut self, pool: u64) {
            self.pool_drops.push(pool);
        }
        fn memory_limit(&mut self, proc: u64, most: usize) {
            self.memory_limits.push((proc, most));
        }
        fn reserve_stack(&mut self, proc: u64, pool: u64, stack_top: u64) -> Result<(), u64> {
            if self.fail_step == Some("reserve") {
                return Err(77);
            }
            self.stack_reserves.push((proc, pool, stack_top));
            Ok(())
        }
        fn user_rights(&mut self, _fs_cap: u64, _auth_door: u64) -> Result<Option<(u64, u64)>, u64> {
            self.user_rights.map(|rights| rights.map(|r| (r, 7)))
        }
        fn fs_clone_session(&mut self, fs_cap: u64, handles: u32, flags: u64) -> Result<Option<(u64, u64)>, u64> {
            self.fs_quotas.push(handles);
            self.fs_flags.push(flags);
            self.cloned_from.push(fs_cap);
            Ok(self.fs_clone.map(|cap| (cap, cap + 1)))
        }
        fn net_word(&mut self, door: u64, op: u64, a0: u64, a1: u64) -> Result<(), u64> {
            self.nets.push((door, op, a0, a1));
            match self.net_refusal {
                Some(e) if op == netsockabi::NS_OP_GIVE => Err(e),
                _ => Ok(()),
            }
        }
        fn fs_lock_move(&mut self, source: u64, target: u64, commit: bool) -> Result<(), u64> {
            self.lock_moves.push((source, target, commit));
            Ok(())
        }
        fn fs_give(&mut self, source: u64, target: u64, handles: &[u64]) -> Result<(), u64> {
            if let Some(e) = self.give_refusal {
                return Err(e);
            }
            self.gives.push((source, target, handles.to_vec()));
            Ok(())
        }

        fn fs_scope(&mut self, source: u64, target: u64, dirs: &[(u64, bool)]) -> Result<(), u64> {
            if let Some(e) = self.give_refusal {
                return Err(e);
            }
            self.scopes.push((source, target, dirs.to_vec()));
            Ok(())
        }
        fn read_file(&mut self, handle: u64, out: &mut [u8]) -> Result<usize, u64> {
            let Some((_, bytes)) = self.files.iter().find(|(h, _)| *h == handle) else {
                return Err(0x1F1);
            };
            let len = bytes.len().min(out.len());
            out[..len].copy_from_slice(&bytes[..len]);
            self.log.push("read");
            Ok(len)
        }
        fn read_fork(&mut self, handle: u64, name: &str, out: &mut [u8]) -> Result<usize, u64> {
            assert_eq!(name, permabi::MANIFEST_FORK);
            let Some((_, bytes)) = self.forks.iter().find(|(h, _)| *h == handle) else {
                return Err(0x1F3);
            };
            let len = bytes.len().min(out.len());
            out[..len].copy_from_slice(&bytes[..len]);
            self.log.push("fork");
            Ok(len)
        }
        fn endpoint_create(&mut self, _brand: u64) -> Result<u64, u64> {
            self.log.push("ep");
            let cap = self.next_cap;
            self.next_cap += 1;
            Ok(cap)
        }
        fn cap_mint(&mut self, receiver: u64, src: u64, _rights: u64) -> Result<u64, u64> {
            self.log.push(if receiver == 0 {
                "mint-launcher"
            } else {
                "mint"
            });
            let _ = src;
            let cap = self.next_cap;
            self.next_cap += 1;
            Ok(cap)
        }
        fn endpoint_grant(
            &mut self,
            _receiver: u64,
            conveyed: u64,
            _brand: u64,
        ) -> Result<u64, u64> {
            self.log.push("grant");
            self.granted.push((conveyed, _brand));
            // "late_grant": the grants refuse once a session was cloned.
            if self.fail_step == Some("grant") || (self.fail_step == Some("late_grant") && !self.cloned_from.is_empty()) {
                return Err(77);
            }
            // "gone_timer": the timer server ended and its door was revoked.
            if self.fail_step == Some("gone_timer") && _brand == crate::launch::word_brand("timer") {
                return Err(u64::from(nomad::abi::code::CAP_NOT_FOUND));
            }
            let cap = self.next_cap;
            self.next_cap += 1;
            Ok(cap)
        }
        fn keeper_set(&mut self, _proc: u64, _start: u64) -> Result<(), u64> {
            self.log.push("keeper");
            Ok(())
        }
        fn argv_bake(&mut self, receiver: u64, blob: &[u8]) -> Result<(), u64> {
            self.log.push("argv");
            self.baked.push((receiver, blob.to_vec()));
            Ok(())
        }
        fn watch_ctx(&mut self, proc: u64, _ep: u64, badge: u64) -> Result<(), u64> {
            self.log.push("watch-ctx");
            self.binds.push((proc, badge));
            Ok(())
        }
        fn task_start(
            &mut self,
            proc: u64,
            _ip: u64,
            _sp: u64,
            _arg: u64,
            _tls: u64,
            death: Option<(u64, u64)>,
        ) -> Result<(), u64> {
            if let Some((ep, badge)) = death {
                self.watch_ctx(proc, ep, badge)?;
            }
            self.log.push("start");
            if self.fail_step == Some("start") {
                return Err(77);
            }
            Ok(())
        }
        fn cpu_time(&mut self, proc: u64) -> u64 {
            proc * 10
        }

        fn task_destroy(&mut self, proc: u64) -> Result<(), u64> {
            self.log.push("destroy");
            let _ = proc;
            Ok(())
        }
        fn door_send(&mut self, door: u64, word: u64) -> Result<(), u64> {
            self.doors.push((door, word));
            Ok(())
        }
        fn wake(&mut self, wake: u64, badge: u64) -> Result<(), u64> {
            self.wakes.push((wake, badge));
            Ok(())
        }
        fn cap_drop(&mut self, cap: u64) -> Result<(), u64> {
            self.drops.push(cap);
            Ok(())
        }
        fn ticket_mint(&mut self, id: u64) -> Result<u64, u64> {
            let cap = self.next_cap;
            self.next_cap += 1;
            self.tickets.push((cap, id));
            Ok(cap)
        }
        fn ticket_check(&mut self, ticket: u64) -> Option<u64> {
            // CAP_SAME against the anchor: only a reference the fake
            // minted is genuine; the reference is spent either way.
            let pos = self.tickets.iter().position(|(c, _)| *c == ticket);
            self.drops.push(ticket);
            pos.map(|i| self.tickets.remove(i).1)
        }

        fn proc_same(&mut self, cap: u64, proc: u64) -> bool {
            // The CAP_SAME stand-in: only an armed pair names the
            // lever. The pair is spent by the match (the real seam's
            // conveyance is destroyed by the handler either way).
            match self.proc_refs.iter().position(|(c, p)| *c == cap && *p == proc) {
                Some(i) => {
                    self.proc_refs.remove(i);
                    true
                }
                None => false,
            }
        }
        fn sink_badge(&mut self, sink: u64) -> Option<u64> {
            self.sinks.iter().find(|(c, _)| *c == sink).map(|(_, b)| *b)
        }
        fn sink_send(&mut self, sink: u64, word: u64) -> crate::watch::SinkSend {
            self.events.push((sink, word));
            crate::watch::SinkSend::Sent
        }
        fn load_suspended(
            &mut self,
            image_handle: u64,
            oracle: &dyn permgate::GateOracle,
            ask: &permgate::GateRequest,
            libs: &[crate::manifest::LibPin],
            _plugin_dirs: &[crate::manifest::PluginDir],
            _posix_root: bool,
        ) -> Result<(u64, u64, u64, u64), LoadRefusal> {
            self.seen_libs.clear();
            self.seen_libs.extend_from_slice(libs);
            // The pipeline's own order: the digest, the oracle's
            // verdict BEFORE any map, then the (fake) task build —
            // the consult's discipline the remote gate answers too.
            let digest = self
                .images
                .iter()
                .find(|(h, _)| *h == image_handle)
                .map(|(_, d)| *d)
                .unwrap_or([0u8; 32]);
            if oracle.verdict(&digest, ask) == Admit::Refused {
                self.log.push("gate-refused");
                return Err(LoadRefusal::Gate);
            }
            if let Some(word) = self.load_refused {
                self.log.push("load-refused");
                return Err(LoadRefusal::Other(word));
            }
            self.log.push("load");
            Ok((0x21, 0x1000, 0x2000, 0x99))
        }
    }

    /// One signed sidecar over a manifest, with a host identity.
    fn signed_sidecar(manifest_text: &[u8], image: &[u8]) -> Vec<u8> {
        use ed25519_compact::{KeyPair, Seed};
        use sha2::{Digest, Sha256};
        let kp = KeyPair::from_seed(Seed::new([7u8; 32]));
        let mut msg = [0u8; 64];
        msg[..32].copy_from_slice(&Sha256::digest(image));
        msg[32..].copy_from_slice(&Sha256::digest(manifest_text));
        let sig = kp.sk.sign(&msg, None);
        let mut page = vec![0u8; 4096];
        page[..manifest_text.len()].copy_from_slice(manifest_text);
        page[4096 - 64..].copy_from_slice(&sig[..]);
        page
    }

    fn dev_key() -> [u8; 32] {
        // The host identity the sidecar builder used ([7u8; 32]'s
        // public half is derived below — the fake gate only needs the
        // key the tests sign with, taken from the same KeyPair).
        use ed25519_compact::{KeyPair, Seed};
        let kp = KeyPair::from_seed(Seed::new([7u8; 32]));
        kp.pk[..].try_into().unwrap()
    }

    fn image_digest(image: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(image).into()
    }

    /// The tests' shared gate: the local oracle over the dev identity
    /// (the host identity the sidecar builder signs with) — a static,
    /// so every `state()` construction borrows the same verdict source
    /// the way the composition borrows its own.
    fn gate() -> &'static LocalGate {
        static GATE: std::sync::OnceLock<LocalGate> = std::sync::OnceLock::new();
        GATE.get_or_init(|| LocalGate::new(dev_key(), true))
    }

    fn state<'a>(
        registry: &'a mut Apps,
        pending: &'a mut ArgvStore,
        waits: &'a mut PendingWaits,
    ) -> Perm<'a> {
        Perm {
            registry,
            pending,
            waits,
            // The tests' watch plane: a fresh table per state (leaked —
            // the test process is short-lived).
            watches: std::boxed::Box::leak(std::boxed::Box::new(Watches::new())),
            pipes: std::boxed::Box::leak(std::boxed::Box::new(crate::pipes::Pipes::new())),
            memfds: std::boxed::Box::leak(std::boxed::Box::new(crate::memfds::Memfds::new())),
            authority: LaunchAuthority {
                keeper_start: 0x50,
                service_ep: 0x60,
                death_ep: 0x60,
                auth_door: 0,
                media_door: 0,
                net_door: 0,
                devices_door: 0,
                pkg_door: 0,
                install_door: 0,
            },
            gate: gate(),
        }
    }

    const MANIFEST: &[u8] =
        b"<app name=\"hello\"><grant service=\"fs\"/><grant service=\"timer\"/></app>";

    fn launch_req() -> Request {
        Request {
            opcode: PM_OP_LAUNCH,
            tag: 5,
            arg: 7,
            arg2: 9,
            caps: [0x40, 0x51, 0x62, 0x73],
        }
    }

    /// Streams a blob into the pending store over the `PM_OP_ARGV`
    /// wire (the real client's own discipline).
    fn stream_argv(
        state: &mut Perm<'_>,
        seam: &mut FakeSeam,
        brand: u64,
        blob: &[u8],
    ) -> Vec<Reply> {
        let mut out = Vec::new();
        for chunk in blob.chunks(16) {
            let mut w0 = [0u8; 8];
            let mut w1 = [0u8; 8];
            // The wire pads the last chunk to the 16-byte word.
            let head = chunk.len().min(8);
            w0[..head].copy_from_slice(&chunk[..head]);
            if chunk.len() > 8 {
                w1[..chunk.len() - 8].copy_from_slice(&chunk[8..]);
            }
            let req = Request {
                opcode: PM_OP_ARGV,
                tag: 1,
                arg: u64::from_le_bytes(w0),
                arg2: u64::from_le_bytes(w1),
                caps: [permabi::VOID_CAP; 4],
            };
            out.push(serve(state, seam, req, brand));
        }
        out
    }

    #[test]
    fn the_users_rights_are_the_launchs_ceiling() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut go = |rights| {
            let mut seam = FakeSeam::new();
            seam.files.push((9, signed_sidecar(MANIFEST, b"image bytes")));
            seam.images.push((7, image_digest(b"image bytes")));
            seam.user_rights = rights;
            let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
            // A refusal comes before anything is loaded or minted.
            assert_eq!(seam.log.contains(&"ep"), reply.status == PM_OK);
            (reply.status, reply.word0)
        };
        let (fs, timer) = (permabi::RIGHT_FS, permabi::RIGHT_TIMER);
        assert_eq!(go(Ok(None)).0, PM_OK);
        assert_eq!(go(Ok(Some(fs | timer | permabi::RIGHT_NET))).0, PM_OK);
        assert_eq!(go(Ok(Some(fs))), (permabi::PM_E_NO_AUTHORITY, timer));
        assert_eq!(go(Err(6)), (permabi::PM_E_NO_AUTHORITY, fs | timer));
    }

    /// Who may change the packages is the account's right to manage accounts,
    /// read in the badge. No user at all is no administrator either.
    #[test]
    fn the_package_service_tells_an_administrator_by_the_badge() {
        const DOOR: u64 = 0x99;
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        perm.authority.pkg_door = DOOR;
        let held = permabi::RIGHT_FS | permabi::RIGHT_PKG;
        for (rights, admin) in [
            (Some(held | authabi::users::USERS_RIGHT_USERS), true),
            (Some(held), false),
            (None, false),
        ] {
            let mut seam = FakeSeam::new();
            let app = b"<app name=\"npkg\"><grant service=\"fs\"/><grant service=\"pkg\"/></app>";
            seam.files.push((9, signed_sidecar(app, b"image bytes")));
            seam.images.push((7, image_digest(b"image bytes")));
            seam.user_rights = Ok(rights);
            let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
            assert_eq!((reply.status, reply.word1), (PM_OK, held));
            let doors: Vec<_> = seam.granted.iter().filter(|(door, _)| *door == DOOR).collect();
            assert_eq!(doors, [&(DOOR, permabi::pkg_app_brand(reply.word0, admin))]);
            // A fork would come with a badge nobody asked SRV.Auth about.
            let app = perm.registry.by_pid(reply.word0).unwrap();
            assert_eq!(app.fork_grants & permabi::RIGHT_PKG, 0);
        }
    }

    /// The network's configuration is an administrator's to change: for
    /// anybody else the program starts all the same, without that door.
    #[test]
    fn the_configurators_door_goes_to_administrators() {
        const DOOR: u64 = 0x99;
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        perm.authority.net_door = DOOR;
        let held = permabi::RIGHT_FS | permabi::RIGHT_NET;
        for (rights, admin) in [
            (Some(held | authabi::users::USERS_RIGHT_USERS), true),
            // The bit itself is no account's: it opens nothing.
            (Some(held | permabi::RIGHT_NETCONF), false),
            (None, false),
        ] {
            let mut seam = FakeSeam::new();
            let app = b"<app name=\"set\"><grant service=\"fs\"/><grant service=\"net\"/><grant service=\"netconf\"/></app>";
            seam.files.push((9, signed_sidecar(app, b"image bytes")));
            seam.images.push((7, image_digest(b"image bytes")));
            seam.user_rights = Ok(rights);
            let mut req = launch_req();
            req.caps[2] = permabi::VOID_CAP;
            let reply = serve(&mut perm, &mut seam, req, 0xAA);
            let mask = if admin { held | permabi::RIGHT_NETCONF } else { held };
            assert_eq!((reply.status, reply.word1), (PM_OK, mask));
            let pid = reply.word0;
            let doors: Vec<_> = seam.granted.iter().filter(|(door, _)| *door == DOOR).copied().collect();
            let mut expected = vec![(DOOR, permabi::net_app_brand(pid))];
            expected.extend(admin.then(|| (DOOR, permabi::net_config_brand(pid))));
            assert_eq!(doors, expected);
        }
    }

    /// v17: the login screen starts a user's desktop with the screen and
    /// the seat; the `wayland` of what the desktop starts is a sender of
    /// the desktop's own door, and nobody else's.
    #[test]
    fn a_desktop_is_the_door_of_its_programs() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let void = [permabi::VOID_CAP; 4];
        let app = b"<app name=\"a\"><grant service=\"fs\"/><grant service=\"wayland\"/></app>";
        let seam_for = |text: &[u8]| {
            let mut seam = FakeSeam::new();
            seam.files.push((9, signed_sidecar(text, b"image bytes")));
            seam.images.push((7, image_digest(b"image bytes")));
            seam.fs_clone = Some(0x800);
            seam.app_pool = Some(0x900);
            seam
        };
        let caps = [0x40, 0x51, 0x62, 0x73];
        let desk = Request { opcode: permabi::PM_OP_LAUNCH_DESKTOP, caps, ..launch_req() };
        let screen = permabi::PM_SERVICE_BRAND;

        // `timer` rides no slot here: the seat's door is never one.
        let timer = b"<app name=\"d\"><grant service=\"fs\"/><grant service=\"timer\"/></app>";
        assert_eq!(serve(&mut perm, &mut seam_for(timer), desk, screen).status, permabi::PM_E_NO_SERVICE);
        // A half-made desktop leaves nothing behind.
        let mut seam = seam_for(app);
        seam.fail_step = Some("desk");
        assert_eq!(serve(&mut perm, &mut seam, desk, screen).status, permabi::PM_E_NO_AUTHORITY);
        assert!(caps.iter().all(|c| seam.drops.contains(c)));
        let void_seat = Request { caps: [0x40, 0x51, 0x62, permabi::VOID_CAP], ..desk };
        assert_eq!(serve(&mut perm, &mut seam_for(app), void_seat, screen).status, permabi::PM_E_NO_AUTHORITY);

        let mut seam = seam_for(app);
        let d = serve(&mut perm, &mut seam, desk, screen);
        assert_eq!((d.status, d.word1), (PM_OK, permabi::RIGHT_FS | permabi::RIGHT_WAYLAND));
        assert_eq!(seam.split_most, usize::MAX);
        assert_eq!(seam.desk_services, [0x62, 0x73]);
        assert!(seam.desk_senders.is_empty(), "no sender of its own door");
        assert!(caps.iter().all(|c| seam.drops.contains(c)), "the manager keeps no conveyed cap");
        let desktop = perm.registry.by_pid(d.word0).unwrap();
        assert_eq!(desktop.desktop, desktop.pid);
        assert_ne!(desktop.desk_door, 0);
        assert_ne!(desktop.desk_door, desktop.service, "the runtime drains its service channel");

        // Its program, and that one's program.
        let mut by = desktop.pid;
        for _ in 0..2 {
            let mut seam = seam_for(app);
            let c = serve(&mut perm, &mut seam, Request { caps: void, ..launch_req() }, by);
            assert_eq!(c.status, PM_OK);
            assert_eq!(seam.split_most, crate::image::SHARE_PAGES);
            assert_eq!(seam.split_own, by == desktop.pid, "a window has pages of its own, what it starts does not");
            assert_eq!(seam.desk_senders, [(desktop.desk_door, permabi::wayland_app_brand(c.word0))]);
            by = c.word0;
        }
        // No program makes a desktop, and outside one there is no such service.
        assert_eq!(serve(&mut perm, &mut seam_for(app), desk, by).status, permabi::PM_E_NO_AUTHORITY);
        let outside = serve(&mut perm, &mut seam_for(app), launch_req(), screen);
        assert_eq!((outside.status, outside.word0), (permabi::PM_E_NO_SERVICE, permabi::RIGHT_WAYLAND));

        // The desktop ends: its door goes, and nobody can be given it.
        let mut seam = seam_for(app);
        let kill = Request { opcode: PM_OP_KILL, arg: desktop.pid, caps: void, ..launch_req() };
        assert_eq!(serve(&mut perm, &mut seam, kill, screen).status, PM_OK);
        assert!(seam.drops.contains(&desktop.desk_door) && seam.drops.contains(&desktop.service));
        let orphan = serve(&mut perm, &mut seam_for(app), Request { caps: void, ..launch_req() }, by);
        assert_eq!((orphan.status, orphan.word0), (permabi::PM_E_NO_SERVICE, permabi::RIGHT_WAYLAND));
    }

    /// B.3: a program launches a program. The child takes the parent's
    /// own FS session and pool (the parent conveys neither), its
    /// services never exceed the parent's, NARROW withholds more, and
    /// the parent is the child's launching brand (it waits and kills).
    #[test]
    fn a_program_launches_a_program_within_its_own_rights() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let void = [permabi::VOID_CAP; 4];
        let fs_only = b"<app name=\"c\"><grant service=\"fs\"/></app>";
        let seam_for = |text: &[u8]| {
            let mut seam = FakeSeam::new();
            seam.files.push((9, signed_sidecar(text, b"image bytes")));
            seam.images.push((7, image_digest(b"image bytes")));
            seam.fs_clone = Some(0x800);
            seam.app_pool = Some(0x900);
            seam
        };
        // The parent: fs + timer, its own session 0x800 and pool 0x900.
        let mut seam = seam_for(MANIFEST);
        let parent = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        assert_eq!(parent.status, PM_OK);
        let p = parent.word0;

        // A child with no conveyance: the parent's session and pool.
        let mut seam = seam_for(fs_only);
        seam.fs_clone = Some(0x810);
        seam.app_pool = Some(0x910);
        let child = serve(&mut perm, &mut seam, Request { caps: void, ..launch_req() }, p);
        assert_eq!((child.status, child.word1), (PM_OK, permabi::RIGHT_FS));
        assert_eq!((seam.cloned_from.as_slice(), seam.split_from.as_slice()), (&[0x800][..], &[0x900][..]));
        assert_eq!(perm.registry.by_pid(child.word0).map(|a| a.brand), Some(p));
        assert!(perm.registry.resolve(p, child.word0).is_some(), "the parent's own child");

        // Narrowed: the parent withholds timer; the child runs without it.
        let narrow = Request { opcode: permabi::PM_OP_NARROW, arg: permabi::RIGHT_TIMER, arg2: 0, ..launch_req() };
        assert_eq!(serve(&mut perm, &mut seam_for(MANIFEST), narrow, p).status, PM_OK);
        let caps = [permabi::VOID_CAP, permabi::VOID_CAP, permabi::VOID_CAP, 0x73];
        let child = serve(&mut perm, &mut seam_for(MANIFEST), Request { caps, ..launch_req() }, p);
        assert_eq!((child.status, child.word1), (PM_OK, permabi::RIGHT_FS));
        // The word was consumed: the next launch grants timer again.
        let child = serve(&mut perm, &mut seam_for(MANIFEST), Request { caps, ..launch_req() }, p);
        assert_eq!((child.status, child.word1), (PM_OK, permabi::RIGHT_FS | permabi::RIGHT_TIMER));

        // Never more than the parent: a child of the fs-only child
        // asking for timer is refused, the missing right in the detail.
        let c = perm.registry.iter_live().find(|a| a.brand == p && a.granted_mask == permabi::RIGHT_FS).unwrap().pid;
        let refused = serve(&mut perm, &mut seam_for(MANIFEST), Request { caps, ..launch_req() }, c);
        assert_eq!((refused.status, refused.word0), (permabi::PM_E_NO_AUTHORITY, permabi::RIGHT_TIMER));
        let narrowing_up = Request { opcode: permabi::PM_OP_NARROW, arg: 0, arg2: 1, ..launch_req() };
        assert_eq!(serve(&mut perm, &mut seam_for(MANIFEST), narrowing_up, p).status, PM_E_ARGS);

        // A console launch: the caps ride packed, the sender first.
        let mut seam = seam_for(fs_only);
        let caps = [0x77, permabi::VOID_CAP, permabi::VOID_CAP, permabi::VOID_CAP];
        let term = Request { opcode: permabi::PM_OP_LAUNCH_TERMINAL, caps, ..launch_req() };
        assert_eq!(serve(&mut perm, &mut seam, term, p).status, PM_OK);
        assert_eq!(seam.consoles, [(0x77, nomad::tranche::ROLE_TERMINAL)]);
        assert_eq!(seam.cloned_from, [0x800]);
        // A plain launch conveying a cap but no purse is not a program's.
        let odd = Request { caps, ..launch_req() };
        assert_eq!(serve(&mut perm, &mut seam_for(fs_only), odd, p).status, permabi::PM_E_NO_AUTHORITY);

        // v12: the files named go to the child's clone, from the
        // parent's session, once each; the word is consumed.
        let pass = |h| Request { opcode: permabi::PM_OP_FILE_PASS, arg: h, arg2: 0, ..launch_req() };
        for h in [5, 9, 5] {
            assert_eq!(serve(&mut perm, &mut seam_for(fs_only), pass(h), p).status, PM_OK);
        }
        let mut seam = seam_for(fs_only);
        seam.fs_clone = Some(0x820);
        let child = serve(&mut perm, &mut seam, Request { caps: void, ..launch_req() }, p);
        assert_eq!(child.status, PM_OK);
        assert_eq!(seam.gives, [(0x800, 0x821, alloc::vec![5, 9])]);
        let mut seam = seam_for(fs_only);
        assert_eq!(serve(&mut perm, &mut seam, Request { caps: void, ..launch_req() }, p).status, PM_OK);
        assert!(seam.gives.is_empty(), "a pass rides one launch");
        // srv-fs refuses a handle: the launch refuses whole.
        assert_eq!(serve(&mut perm, &mut seam_for(fs_only), pass(77), p).status, PM_OK);
        let mut seam = seam_for(fs_only);
        seam.give_refusal = Some(fs::FS_E_BAD_HANDLE);
        let refused = serve(&mut perm, &mut seam, Request { caps: void, ..launch_req() }, p);
        assert_eq!((refused.status, refused.word0), (permabi::PM_E_NO_AUTHORITY, fs::FS_E_BAD_HANDLE));
        // Not a registered app: no files to pass.
        assert_eq!(serve(&mut perm, &mut seam_for(fs_only), pass(5), 0xDEAD).status, permabi::PM_E_NO_AUTHORITY);

        // v18: the directories named are all the child sees; the words
        // ride one launch.
        let scope = |attr, h| Request { opcode: permabi::PM_OP_LAUNCH_ATTR, arg: attr, arg2: h, ..launch_req() };
        let plain = || Request { caps: void, ..launch_req() };
        for word in [scope(permabi::PM_ATTR_SCOPE_FULL, 5), scope(permabi::PM_ATTR_SCOPE_READ, 9)] {
            assert_eq!(serve(&mut perm, &mut seam_for(fs_only), word, p).status, PM_OK);
        }
        let mut seam = seam_for(fs_only);
        seam.fs_clone = Some(0x820);
        assert_eq!(serve(&mut perm, &mut seam, plain(), p).status, PM_OK);
        assert_eq!(seam.scopes, [(0x800, 0x821, alloc::vec![(5, false), (9, true)])]);
        let mut seam = seam_for(fs_only);
        assert_eq!(serve(&mut perm, &mut seam, plain(), p).status, PM_OK);
        assert!(seam.scopes.is_empty());
        // It never starts with more: a refusal of srv-fs, no session of
        // its own to scope, or a word too many.
        for i in 0..2 {
            for word in [scope(permabi::PM_ATTR_SCOPE_FULL, 5), scope(permabi::PM_ATTR_SCOPE_READ, 9)] {
                assert_eq!(serve(&mut perm, &mut seam_for(fs_only), word, p).status, PM_OK);
            }
            let mut seam = seam_for(fs_only);
            if i == 0 {
                seam.give_refusal = Some(fs::FS_E_NOT_DIR);
            } else {
                seam.fs_clone = None;
            }
            assert_ne!(serve(&mut perm, &mut seam, plain(), p).status, PM_OK);
        }
        for h in 0..permabi::PM_SCOPES_MAX as u64 {
            assert_eq!(serve(&mut perm, &mut seam_for(fs_only), scope(permabi::PM_ATTR_SCOPE_READ, h), p).status, PM_OK);
        }
        assert_eq!(serve(&mut perm, &mut seam_for(fs_only), scope(permabi::PM_ATTR_SCOPE_READ, 99), p).status, PM_E_ARGS);
    }

    /// v13: a program hands its sockets to a child (SRV.Net GIVE from
    /// its pid to the child's, before the child runs); a refused GIVE
    /// refuses the launch and takes back what was given; a dead net app
    /// lets go of its sockets (DROP).
    #[test]
    fn a_program_hands_its_sockets_to_a_child() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let void = [permabi::VOID_CAP; 4];
        let net_app = b"<app name=\"n\"><grant service=\"fs\"/><grant service=\"net\"/></app>";
        let seam_for = |text: &[u8]| {
            let mut seam = FakeSeam::new();
            seam.files.push((9, signed_sidecar(text, b"image bytes")));
            seam.images.push((7, image_digest(b"image bytes")));
            seam.fs_clone = Some(0x800);
            seam.app_pool = Some(0x900);
            seam
        };
        let pass = |h| Request { opcode: permabi::PM_OP_SOCK_PASS, arg: h, arg2: 0, ..launch_req() };
        // No net plane: the pass refuses (libposix then leaves the
        // socket behind, as before).
        let q = serve(&mut perm, &mut seam_for(net_app), launch_req(), 0xAA).word0;
        assert_eq!(serve(&mut perm, &mut seam_for(net_app), pass(3), q).status, permabi::PM_E_NO_SERVICE);
        perm.authority.net_door = 0x66;
        // Net the launcher conveyed (caps[2]): not under the app's own
        // badge — refused the same way.
        let conveyed = serve(&mut perm, &mut seam_for(net_app), launch_req(), 0xAA).word0;
        assert_eq!(serve(&mut perm, &mut seam_for(net_app), pass(3), conveyed).status, permabi::PM_E_NO_SERVICE);
        // Net off the manager's door: the parent's sockets can go.
        let caps = [0x40, 0x51, permabi::VOID_CAP, permabi::VOID_CAP];
        let p = serve(&mut perm, &mut seam_for(net_app), Request { caps, ..launch_req() }, 0xAA).word0;
        let (give, drop) = (netsockabi::NS_OP_GIVE, netsockabi::NS_OP_DROP);
        for h in [3, 4, 3] {
            assert_eq!(serve(&mut perm, &mut seam_for(net_app), pass(h), p).status, PM_OK);
        }
        let mut seam = seam_for(net_app);
        let child = serve(&mut perm, &mut seam, Request { caps: void, ..launch_req() }, p);
        assert_eq!(child.status, PM_OK);
        let c = child.word0;
        assert_eq!(seam.nets, [(0x66, give, 3, p | c << 32), (0x66, give, 4, p | c << 32)]);
        // A socket the parent does not hold: refused whole, given back.
        assert_eq!(serve(&mut perm, &mut seam_for(net_app), pass(9), p).status, PM_OK);
        let mut seam = seam_for(net_app);
        seam.net_refusal = Some(netsockabi::E_BAD_HANDLE);
        let refused = serve(&mut perm, &mut seam, Request { caps: void, ..launch_req() }, p);
        assert_eq!((refused.status, refused.word0), (permabi::PM_E_NO_AUTHORITY, netsockabi::E_BAD_HANDLE));
        assert_eq!(seam.nets.last().map(|n| n.1), Some(drop));
        // The child is killed: its holdings end.
        let mut seam = seam_for(net_app);
        assert_eq!(serve(&mut perm, &mut seam, Request { opcode: PM_OP_SIGNAL, arg: c, arg2: 9, caps: void, ..launch_req() }, p).status, PM_OK);
        assert_eq!(seam.nets, [(0x66, drop, c, 0)]);
        // Not a registered app: nothing to pass.
        assert_eq!(serve(&mut perm, &mut seam_for(net_app), pass(3), 0xDEAD).status, permabi::PM_E_NO_AUTHORITY);
    }

    /// v14: an app makes an object, grows it from its own pool, maps it
    /// into its own space, hands it to a child; the object goes with
    /// the last reference.
    #[test]
    fn a_shared_memory_object_reaches_a_child() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let void = [permabi::VOID_CAP; 4];
        let fs_only = b"<app name=\"c\"><grant service=\"fs\"/></app>";
        let seam_for = || {
            let mut seam = FakeSeam::new();
            seam.files.push((9, signed_sidecar(fs_only, b"image bytes")));
            seam.images.push((7, image_digest(b"image bytes")));
            seam.fs_clone = Some(0x800);
            seam.app_pool = Some(0x900);
            seam
        };
        let mut seam = seam_for();
        let p = serve(&mut perm, &mut seam, launch_req(), 0xAA).word0;
        let word = |op, arg, arg2| Request { opcode: op, arg, arg2, caps: void, ..launch_req() };
        let id = serve(&mut perm, &mut seam, word(permabi::PM_OP_MEMFD_CREATE, 0, 0), p).word0;
        assert_eq!(serve(&mut perm, &mut seam, word(permabi::PM_OP_MEMFD_RESIZE, id, 5000), p).status, PM_OK);
        assert_eq!(seam.memfd_frames, [(0x900, 2)], "one 16 KiB frame from the app's own pool");
        assert_eq!(serve(&mut perm, &mut seam, word(permabi::PM_OP_MEMFD_SIZE, id, 0), p).word0, 5000);
        let flags = permabi::PM_MEMFD_MAP_READ | permabi::PM_MEMFD_MAP_WRITE | permabi::PM_MEMFD_MAP_REF;
        let (a, b) = permabi::memfd_map_words(id, flags, 0, 0x4000_0000, 4);
        assert_eq!(serve(&mut perm, &mut seam, word(permabi::PM_OP_MEMFD_MAP, a, b), p).status, PM_OK);
        let proc = perm.registry.by_pid(p).unwrap().proc_cap;
        assert_eq!(seam.memfd_maps, [(proc, 0x5001, 0, 2, 0x4000_0000)], "only the pages the size covers");
        // Handed to a child, which holds it once.
        assert_eq!(serve(&mut perm, &mut seam, word(permabi::PM_OP_MEMFD_PASS, id, 0), p).status, PM_OK);
        let mut seam = seam_for();
        let c = serve(&mut perm, &mut seam, Request { caps: void, ..launch_req() }, p).word0;
        assert_eq!(serve(&mut perm, &mut seam, word(permabi::PM_OP_MEMFD_SIZE, id, 0), c).word0, 5000);
        // A stranger reaches nothing.
        assert_eq!(serve(&mut perm, &mut seam, word(permabi::PM_OP_MEMFD_SIZE, id, 0), 0xDEAD).status, permabi::PM_E_NO_AUTHORITY);
        // The parent lets go of both references; the child still holds it.
        for _ in 0..2 {
            assert_eq!(serve(&mut perm, &mut seam, word(permabi::PM_OP_MEMFD_CLOSE, id, 0), p).status, PM_OK);
        }
        assert!(seam.memfd_freed.is_empty());
        assert_eq!(serve(&mut perm, &mut seam, word(permabi::PM_OP_MEMFD_CLOSE, id, 0), c).status, PM_OK);
        assert_eq!(seam.memfd_freed, [0x5001]);
    }

    /// A launch takes only its own brand's pending words: another
    /// brand's argv, respawn or narrowing never rides it.
    #[test]
    fn a_launch_never_takes_a_strangers_pending_words() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files.push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        stream_argv(&mut perm, &mut seam, 0xBB, b"secret\0\0");
        let narrow = Request { opcode: permabi::PM_OP_NARROW, arg: permabi::RIGHT_FS, arg2: 0, ..launch_req() };
        assert_eq!(serve(&mut perm, &mut seam, narrow, 0xAA).status, PM_E_ARGS);
        assert_eq!(serve(&mut perm, &mut seam, launch_req(), 0xAA).status, PM_OK);
        assert!(seam.baked.is_empty(), "the stranger's blob stayed its own");
        assert_eq!(perm.pending.len(), 16);
    }

    #[test]
    fn the_manifests_fs_words_ride_the_fs_clone() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        let text = b"<app name=\"hello\"><grant service=\"fs\" handles=\"300\" history=\"purge\"/></app>";
        seam.files.push((9, signed_sidecar(text, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        assert_eq!(serve(&mut perm, &mut seam, launch_req(), 0xAA).status, PM_OK);
        assert_eq!((&seam.fs_quotas[..], &seam.fs_flags[..]), (&[300][..], &[fs::FS_CLONE_PURGE][..]));
        // Without the words: the launcher's own quota, and no old states.
        let mut seam = FakeSeam::new();
        seam.files.push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        assert_eq!(serve(&mut perm, &mut seam, launch_req(), 0xAA).status, PM_OK);
        assert_eq!((&seam.fs_quotas[..], &seam.fs_flags[..]), (&[0][..], &[0][..]));
    }

    #[test]
    fn a_full_launch_answers_and_registries() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        assert_eq!(reply.status, PM_OK);
        // The pid: the manager's own counter (v5 — never a cap slot,
        // whose per-type index starts at 0).
        assert_eq!(reply.word0, permabi::PM_PID_FIRST, "the pid, not the task id");
        assert_eq!(
            reply.word1,
            permabi::RIGHT_FS | permabi::RIGHT_TIMER,
            "the granted mask"
        );
        assert_ne!(
            reply.proc_cap,
            permabi::VOID_CAP,
            "the launcher's proc view rides caps[0]"
        );
        // The effect order (the pipeline's contract): read → load →
        // ep → mint(+0) → grant(+1 doorbell, badged pid) → mint(+2
        // pool) → grant(fs) → grant(timer) → grant(pm) → keeper →
        // mint-launcher → watch-ctx (before the first instruction) → start.
        assert_eq!(
            seam.log,
            vec![
                "read",
                "load",
                "ep",
                "mint",
                "grant",
                "mint",
                "grant",
                "grant",
                "grant",
                "keeper",
                "mint-launcher",
                "watch-ctx",
                "start",
            ]
        );
        assert_eq!(apps.len(), 1);
        let row = apps.by_pid(permabi::PM_PID_FIRST).unwrap();
        assert_eq!(row.brand, 0xAA);
        assert_eq!(row.granted_mask, reply.word1);
        assert_eq!(row.exit, None, "born alive");
        // The death bind: the ctx under the proc cap, badged with the pid.
        assert_eq!(seam.binds, vec![(row.proc_cap, permabi::PM_PID_FIRST)]);
    }

    #[test]
    fn launch_refusals_release_the_service_channel_before_retry() {
        for step in ["reserve", "grant", "start"] {
            let mut apps = Apps::new();
            let mut pending = ArgvStore::new();
            let mut waits = PendingWaits::new();
            let mut perm = state(&mut apps, &mut pending, &mut waits);
            let mut seam = FakeSeam::new();
            seam.files.push((9, signed_sidecar(MANIFEST, b"image bytes")));
            seam.images.push((7, image_digest(b"image bytes")));
            let first_cap = seam.next_cap;
            seam.fail_step = Some(step);

            let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
            assert_eq!(reply.status, PM_E_RESOURCES);
            assert!(perm.registry.is_empty());
            assert!(seam.log.contains(&"destroy"));
            // What the request conveyed goes last, whatever happened.
            let conveyed = launch_req().caps;
            assert!(seam.drops.ends_with(&conveyed));
            seam.drops.truncate(seam.drops.len() - conveyed.len());
            if step == "reserve" {
                assert!(!seam.log.contains(&"ep"));
                assert!(seam.drops.is_empty());
            } else {
                assert!(seam.log.contains(&"ep"));
                if step == "start" {
                    // The launcher's view is prepared before TASK_START
                    // and must be destroyed along with the service cap.
                    assert_eq!(seam.drops, [seam.next_cap - 1, first_cap]);
                } else {
                    assert_eq!(seam.drops, [first_cap]);
                }
            }

            seam.fail_step = None;
            let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
            assert_eq!(reply.status, PM_OK);
            let app = perm.registry.by_pid(reply.word0).unwrap();
            assert!(!seam.drops.contains(&app.service));
        }
    }

    #[test]
    fn the_manifest_rides_the_images_own_fork() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.forks.push((7, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        // One handle in both slots: no sidecar file at all.
        let req = Request { arg2: 7, ..launch_req() };
        let reply = serve(&mut perm, &mut seam, req, 0xAA);
        assert_eq!(reply.status, PM_OK);
        assert_eq!(seam.log[0], "fork");
        assert!(!seam.log.contains(&"read"), "no sidecar read");

        // No fork and no separate sidecar: the bad-handle refusal.
        let mut seam = FakeSeam::new();
        seam.images.push((7, image_digest(b"image bytes")));
        let reply = serve(&mut perm, &mut seam, Request { arg2: 7, ..launch_req() }, 0xAA);
        assert_eq!(reply.status, permabi::PM_E_BAD_HANDLE);

        // No fork, a legacy sidecar handle: read as before.
        let mut seam = FakeSeam::new();
        seam.files.push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        assert_eq!(reply.status, PM_OK);
        assert_eq!(seam.log[0], "read");
    }

    #[test]
    fn the_birth_blob_streams_and_bakes() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        // The blob: argv rows, the empty row, envp rows, the empty
        // row, the fd map — the fork marker rides inside envp.
        let blob: &[u8] = b"prog\0-v\0\0HOME=/\0LIBPOSIX_FORK_PID=42\0\0fd=1:17\0fd=2:18\0";
        let replies = stream_argv(&mut perm, &mut seam, 0xAA, blob);
        assert!(replies.iter().all(|r| r.status == PM_OK));
        // Four 16-byte chunks on the wire (the last padded) — 64 bytes.
        assert_eq!(perm.pending.len(), 64);
        // A foreign brand's append over the pending blob refuses.
        let reply = serve(
            &mut perm,
            &mut seam,
            Request {
                opcode: PM_OP_ARGV,
                tag: 2,
                arg: 0x4142,
                arg2: 0x4344,
                caps: [permabi::VOID_CAP; 4],
            },
            0xBB,
        );
        assert_eq!(reply.status, PM_E_ARGS);
        assert_eq!(
            reply.word0 as usize, 64,
            "the pending length rides the detail"
        );
        // The launch consumes the blob whole and bakes it verbatim
        // (the wire pads the last chunk to the 16-byte word).
        let mut padded = blob.to_vec();
        padded.resize(64, 0);
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        assert_eq!(reply.status, PM_OK);
        // The bake's receiver is the child's proc cap (the fake's 0x99).
        assert_eq!(seam.baked, vec![(0x99, padded)], "baked verbatim, opaque");
        // The store is empty again — a second launch carries nothing.
        assert_eq!(perm.pending.len(), 0);
        let reply = serve(
            &mut perm,
            &mut seam,
            Request {
                opcode: PM_OP_LAUNCH,
                tag: 6,
                arg: 7,
                arg2: 9,
                caps: [0x40, 0x51, 0x62, 0x73],
            },
            0xAA,
        );
        assert_eq!(reply.status, PM_OK);
        assert_eq!(seam.baked.len(), 1, "no stale blob rides twice");
    }

    #[test]
    fn cancel_pending_launch_is_brand_scoped() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        assert!(stream_argv(&mut perm, &mut seam, 0xAA, b"old").iter().all(|r| r.status == PM_OK));
        let reset = Request { opcode: permabi::PM_OP_ARGV_RESET, tag: 5, arg: 0, arg2: 0, caps: [VOID_CAP; 4] };
        assert_eq!(serve(&mut perm, &mut seam, reset, 0xBB).status, PM_OK);
        assert_eq!(perm.pending.len(), 16);
        assert_eq!(serve(&mut perm, &mut seam, reset, 0xAA).status, PM_OK);
        assert_eq!(perm.pending.len(), 0);
        assert!(stream_argv(&mut perm, &mut seam, 0xBB, b"new").iter().all(|r| r.status == PM_OK));
    }

    #[test]
    fn the_argv_budget_refuses_loudly() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        for _ in 0..(PM_ARGV_MAX / 16) {
            let r = serve(
                &mut perm,
                &mut seam,
                Request {
                    opcode: PM_OP_ARGV,
                    tag: 1,
                    arg: 1,
                    arg2: 1,
                    caps: [permabi::VOID_CAP; 4],
                },
                0xAA,
            );
            assert_eq!(r.status, PM_OK);
        }
        // One chunk past the budget: the loud refusal, the detail the
        // budget itself.
        let reply = serve(
            &mut perm,
            &mut seam,
            Request {
                opcode: PM_OP_ARGV,
                tag: 1,
                arg: 1,
                arg2: 1,
                caps: [permabi::VOID_CAP; 4],
            },
            0xAA,
        );
        assert_eq!(reply.status, PM_E_ARGS);
        assert_eq!(reply.word0 as usize, PM_ARGV_MAX);
    }

    #[test]
    fn a_tampered_image_refuses_the_signature() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        // The sidecar signs `image bytes`; the file the load sees is
        // `other bytes` — the digest mismatches, the gate refuses
        // before the first map.
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"other bytes")));
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        assert_eq!(reply.status, permabi::PM_E_SIGNATURE);
        assert!(apps.is_empty(), "a refused launch registers nothing");
        assert_eq!(
            seam.log,
            vec!["read", "gate-refused"],
            "nothing mapped, nothing granted"
        );
    }

    #[test]
    fn the_gate_off_signs_nothing_but_launches() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        // The off gate: the local oracle, checking = false (the same
        // world the remote gate's `perm.signcheck = off` answers).
        let off = LocalGate::new(dev_key(), false);
        let mut perm = Perm {
            registry: &mut apps,
            pending: &mut pending,
            waits: &mut waits,
            watches: std::boxed::Box::leak(std::boxed::Box::new(Watches::new())),
            pipes: std::boxed::Box::leak(std::boxed::Box::new(crate::pipes::Pipes::new())),
            memfds: std::boxed::Box::leak(std::boxed::Box::new(crate::memfds::Memfds::new())),
            authority: LaunchAuthority {
                keeper_start: 0x50,
                service_ep: 0x60,
                death_ep: 0x60,
                auth_door: 0,
                media_door: 0,
                net_door: 0,
                devices_door: 0,
                pkg_door: 0,
                install_door: 0,
            },
            gate: &off,
        };
        let mut seam = FakeSeam::new();
        // A garbage tail: the gate is off, the verdict is Unsigned.
        let mut page = vec![0u8; 4096];
        page[..MANIFEST.len()].copy_from_slice(MANIFEST);
        page[4096 - 64..].fill(0xEE);
        seam.files.push((9, page));
        seam.images.push((7, [0u8; 32]));
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        assert_eq!(
            reply.status, PM_OK,
            "the documented dev mode launches unverified"
        );
        assert_eq!(apps.len(), 1);
    }

    #[test]
    fn a_declared_service_the_session_lacks_refuses() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        // The manifest declares net; the session conveyed no net cap
        // (caps[2] void) — the honest refusal, before any load.
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        let req = Request {
            opcode: PM_OP_LAUNCH,
            tag: 5,
            arg: 7,
            arg2: 9,
            caps: [0x40, 0x51, permabi::VOID_CAP, permabi::VOID_CAP],
        };
        let reply = serve(&mut perm, &mut seam, req, 0xAA);
        assert_eq!(reply.status, permabi::PM_E_NO_SERVICE);
        assert_eq!(
            reply.word0,
            permabi::RIGHT_TIMER,
            "the detail names which service"
        );
        // The sidecar read happened (the manifest had to parse to name
        // its grants); nothing else did — no load, no grants, no lift.
        assert_eq!(
            seam.log,
            vec!["read"],
            "the refusal precedes every load effect"
        );
    }

    #[test]
    fn kill_status_and_wait_scope_by_brand() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        let pid = reply.word0; // 0x100
        // STATUS from the launching brand answers; a foreign brand's
        // same pid refuses (the pid is not authority).
        let status = Request {
            opcode: PM_OP_STATUS,
            tag: 2,
            arg: pid,
            arg2: 0,
            caps: [permabi::VOID_CAP; 4],
        };
        let reply = serve(&mut perm, &mut seam, status, 0xAA);
        assert_eq!(reply.status, PM_OK);
        assert_eq!(reply.word0, 1, "alive");
        assert_eq!(reply.word1, permabi::RIGHT_FS | permabi::RIGHT_TIMER);
        let reply = serve(&mut perm, &mut seam, status, 0xBB);
        assert_eq!(reply.status, PM_E_NO_TASK);
        // WAIT while the child lives: the poll word (reaped = 0).
        let wait = Request {
            opcode: PM_OP_WAIT,
            tag: 2,
            arg: pid,
            arg2: 0,
            caps: [permabi::VOID_CAP; 4],
        };
        let reply = serve(&mut perm, &mut seam, wait, 0xAA);
        assert_eq!(reply, Reply::waited(2, 0, 0));

        // The death word arrives (badge = pid, the raw word in
        // data[1]): the row zombies, the death word stores whole.
        // Poke the store through perm's own borrow — apps is already
        // mutably borrowed for perm's whole lifetime.
        perm.registry.set_exit(pid, (1 << 60) | 3);
        // A foreign brand's WAIT refuses; the launcher's reaps.
        let reply = serve(&mut perm, &mut seam, wait, 0xBB);
        assert_eq!(reply.status, PM_E_NO_TASK);
        let reply = serve(&mut perm, &mut seam, wait, 0xAA);
        assert_eq!(reply, Reply::waited(2, 1, (1 << 60) | 3));
        assert!(
            perm.registry.by_pid(pid).is_none(),
            "reaped — the row retired"
        );
        // A second WAIT: the child is gone.
        let reply = serve(&mut perm, &mut seam, wait, 0xAA);
        assert_eq!(reply.status, PM_E_NO_TASK);
        // KILL from the foreign brand refuses; from the launcher it
        // destroys and answers; the row stays a zombie with the kill
        // word for the launcher's WAIT (v10).
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        let pid2 = reply.word0;
        let kill = Request {
            opcode: PM_OP_KILL,
            tag: 3,
            arg: pid2,
            arg2: 0,
            caps: [permabi::VOID_CAP; 4],
        };
        let reply = serve(&mut perm, &mut seam, kill, 0xBB);
        assert_eq!(reply.status, PM_E_NO_TASK);
        let reply = serve(&mut perm, &mut seam, kill, 0xAA);
        assert_eq!(reply.status, PM_OK);
        assert_eq!(perm.registry.by_pid(pid2).map(|a| a.exit), Some(Some(KILL_WORD)));
        // The dead pid answers dead for the launcher, then its WAIT
        // reaps the kill word and the pid is gone.
        let status = Request {
            opcode: PM_OP_STATUS,
            tag: 2,
            arg: pid2,
            arg2: 0,
            caps: [permabi::VOID_CAP; 4],
        };
        let reply = serve(&mut perm, &mut seam, status, 0xAA);
        assert_eq!((reply.status, reply.word0), (PM_OK, 0));
        // Killing an already exited child must not eat its wait word.
        assert_eq!(serve(&mut perm, &mut seam, kill, 0xAA).status, PM_OK);
        let wait2 = Request { opcode: PM_OP_WAIT, tag: 4, arg: pid2, arg2: 0, caps: [permabi::VOID_CAP; 4] };
        assert_eq!(serve(&mut perm, &mut seam, wait2, 0xAA), Reply::waited(4, 1, KILL_WORD));
        let reply = serve(&mut perm, &mut seam, status, 0xAA);
        assert_eq!(reply.status, PM_E_NO_TASK);
    }

    #[test]
    fn the_any_child_wait_reaps_the_first_zombie() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let a = serve(&mut perm, &mut seam, launch_req(), 0xAA).word0;
        let b = serve(
            &mut perm,
            &mut seam,
            Request {
                opcode: PM_OP_LAUNCH,
                tag: 6,
                arg: 7,
                arg2: 9,
                caps: [0x40, 0x51, 0x62, 0x73],
            },
            0xAA,
        )
        .word0;
        // pid = 0 with no zombies: the poll word.
        let any = Request {
            opcode: PM_OP_WAIT,
            tag: 2,
            arg: 0,
            arg2: 0,
            caps: [permabi::VOID_CAP; 4],
        };
        assert_eq!(
            serve(&mut perm, &mut seam, any, 0xAA),
            Reply::waited(2, 0, 0)
        );
        // Only b dies: the any-word reaps b (the first zombie), a lives.
        perm.registry.set_exit(b, (1 << 60) | 7);
        assert_eq!(
            serve(&mut perm, &mut seam, any, 0xAA),
            Reply::waited(2, b, (1 << 60) | 7)
        );
        assert!(perm.registry.by_pid(a).is_some());
        assert!(perm.registry.by_pid(b).is_none());
    }

    #[test]
    fn the_exec_relay_arms_rekeys_and_suppresses() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        let pid = reply.word0; // 0x100
        let proc0 = perm.registry.by_pid(pid).unwrap().proc_cap; // 0x99
        // Arm the respawn: the app itself (badge = its own pid) can —
        // the authority word; a foreign brand cannot.
        let arm = Request {
            opcode: PM_OP_RESPAWN,
            tag: 3,
            arg: pid,
            arg2: 0,
            caps: [permabi::VOID_CAP; 4],
        };
        let reply = serve(&mut perm, &mut seam, arm, 0x77);
        assert_eq!(reply.status, PM_E_NO_TASK);
        let reply = serve(&mut perm, &mut seam, arm, pid);
        assert_eq!(reply.status, PM_OK, "the app's own badge arms its respawn");
        // The watch plane: a class server watches the old image, and
        // the old image holds one more (unredeemed) ticket.
        let watch = arm_watch(&mut perm, &mut seam, pid);
        assert_eq!(watch.status, PM_OK);
        let stale = serve(&mut perm, &mut seam, req(PM_OP_WATCH_TICKET, 0, [VOID_CAP; 4]), pid);
        // Stream the replacement's argv, then the launch: the row
        // REKEYS (same pid, new task id), the old ctx's bind re-badges
        // to the suppression bit BEFORE the lift.
        stream_argv(&mut perm, &mut seam, pid, b"newprog\0\0\0\0");
        let reply = serve(&mut perm, &mut seam, launch_req(), pid);
        assert_eq!(reply.status, PM_OK);
        assert_eq!(reply.word0, pid, "the replacement answers the OLD pid");
        let row = perm.registry.by_pid(pid).unwrap();
        assert_eq!(row.brand, 0xAA, "the row's brand survives the swap");
        assert_eq!(row.exit, None, "the replacement lives");
        // The exec event left for the watcher (the old image's sessions
        // are dead), and the old image's ticket redeems nothing.
        assert_eq!(seam.events, vec![(SINK_CAP, permabi::pm_watch_exec_word())]);
        seam.sinks.push((0x903, SINK_BADGE));
        let late = serve(&mut perm, &mut seam, req(PM_OP_WATCH, 0, [stale.proc_cap, 0x903, VOID_CAP, VOID_CAP]), SERVER);
        assert_eq!(late.status, PM_E_BAD_TICKET);
        // The binds, all on the proc cap (the ctx's own coordinate):
        // the first launch's watch, the suppression bind (old ctx,
        // pid|SUPPRESS), then the new ctx's bind (the pid alone).
        assert_eq!(seam.binds[0], (proc0, pid));
        assert_eq!(seam.binds[1], (proc0, pid | PM_DEATH_SUPPRESS));
        assert_eq!(seam.binds[2], (row.proc_cap, pid));
        // The displaced image's levers park until its relay exit.
        let parked = perm.registry.pop_retired(pid).unwrap();
        assert_eq!(parked.proc_cap, proc0);
        assert_ne!(parked.service, row.service);
        // A plain death of the replacement: the row zombies under the
        // same pid; the parent's WAIT reaps it.
        perm.registry.set_exit(pid, (1 << 60) | 5);
        let wait = Request {
            opcode: PM_OP_WAIT,
            tag: 4,
            arg: pid,
            arg2: 0,
            caps: [permabi::VOID_CAP; 4],
        };
        let reply = serve(&mut perm, &mut seam, wait, 0xAA);
        assert_eq!(reply, Reply::waited(4, 1, (1 << 60) | 5));
    }

    /// An `execve` changes the image, not what the program may hold: the pool
    /// stays, whether the new image runs or not.
    #[test]
    fn a_respawn_goes_on_with_its_pool() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let seam_for = |pool: Option<u64>| {
            let mut seam = FakeSeam::new();
            seam.files.push((9, signed_sidecar(b"<app name=\"c\"><grant service=\"fs\"/></app>", b"image bytes")));
            seam.images.push((7, image_digest(b"image bytes")));
            seam.fs_clone = Some(0x800);
            seam.app_pool = pool;
            seam
        };
        let pid = serve(&mut perm, &mut seam_for(Some(0x900)), launch_req(), 0xAA).word0;
        let void = [permabi::VOID_CAP; 4];
        let arm = Request { opcode: PM_OP_RESPAWN, tag: 3, arg: pid, arg2: 0, caps: void };
        let again = Request { caps: void, ..launch_req() };

        let mut refused = seam_for(Some(0x910));
        refused.fail_step = Some("reserve");
        assert_eq!(serve(&mut perm, &mut refused, arm, pid).status, PM_OK);
        assert_ne!(serve(&mut perm, &mut refused, again, pid).status, PM_OK);
        assert!(refused.split_from.is_empty() && refused.pool_drops.is_empty());
        assert_eq!(perm.registry.by_pid(pid).unwrap().app_pool, 0x900);

        let mut seam = seam_for(Some(0x910));
        assert_eq!(serve(&mut perm, &mut seam, arm, pid).status, PM_OK);
        assert_eq!(serve(&mut perm, &mut seam, again, pid).word0, pid);
        let row = perm.registry.by_pid(pid).unwrap();
        assert_eq!(row.app_pool, 0x900);
        assert!(seam.split_from.is_empty() && seam.pool_drops.is_empty());
        assert_eq!(seam.memory_limits, [(row.proc_cap, crate::image::SHARE_PAGES)]);
        assert_eq!(seam.stack_reserves[0].1, 0x900);
        assert_eq!(perm.registry.pop_retired(pid).unwrap().app_pool, 0, "the old image leaves the pool alone");
    }

    /// v20: the child of a fork shares the terminal its parent sent along,
    /// and the manager keeps no door of it.
    #[test]
    fn a_fork_shares_the_terminal() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files.push((9, signed_sidecar(b"<app name=\"c\"><grant service=\"fs\"/></app>", b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        seam.fs_clone = Some(0x800);
        seam.app_pool = Some(0x900);
        let pid = serve(&mut perm, &mut seam, launch_req(), 0xAA).word0;
        perm.registry.update(pid, |a| a.runtime = permabi::PM_RUNTIME_POSIX);
        let void = [permabi::VOID_CAP; 4];
        let mut fork = |seam: &mut FakeSeam, caps| {
            let blob = Request { opcode: PM_OP_ARGV, tag: 1, arg: 0x7000, arg2: 0, caps: void };
            assert_eq!(serve(&mut perm, seam, blob, pid).status, PM_OK);
            seam.drops.clear();
            serve(&mut perm, seam, Request { opcode: permabi::PM_OP_FORK, tag: 2, arg: 0x5000, arg2: 0x6000, caps }, pid).status
        };
        assert_eq!(fork(&mut seam, void), PM_OK);
        assert!(seam.consoles.is_empty());
        assert_eq!(fork(&mut seam, [0x77, permabi::VOID_CAP, permabi::VOID_CAP, permabi::VOID_CAP]), PM_OK);
        assert_eq!(seam.consoles, [(0x77, nomad::tranche::ROLE_TERMINAL)]);
        assert_eq!(seam.drops, [0x77]);
        // One terminal and nothing else; what came is dropped all the same.
        assert_eq!(fork(&mut seam, [0x77, 0x78, permabi::VOID_CAP, permabi::VOID_CAP]), PM_E_ARGS);
        assert_eq!((seam.consoles.len(), seam.drops.as_slice()), (1, &[0x77, 0x78][..]));
    }

    /// v13: an execve'd net app keeps the sockets it passed (KEEP each,
    /// then the commit); none is given to anyone.
    #[test]
    fn an_execve_keeps_the_passed_sockets() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        perm.authority.net_door = 0x66;
        let net_app = b"<app name=\"n\"><grant service=\"fs\"/><grant service=\"net\"/></app>";
        let mut seam = FakeSeam::new();
        seam.files.push((9, signed_sidecar(net_app, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        seam.fs_clone = Some(0x820);
        let caps = [0x40, 0x51, permabi::VOID_CAP, permabi::VOID_CAP];
        let pid = serve(&mut perm, &mut seam, Request { caps, ..launch_req() }, 0xAA).word0;
        assert!(seam.lock_moves.is_empty(), "a launch starts with no locks");
        let pass = Request { opcode: permabi::PM_OP_SOCK_PASS, arg: 5, arg2: 0, caps: [VOID_CAP; 4], ..launch_req() };
        assert_eq!(serve(&mut perm, &mut seam, pass, pid).status, PM_OK);
        let arm = Request { opcode: PM_OP_RESPAWN, tag: 3, arg: pid, arg2: 0, caps: [VOID_CAP; 4] };
        assert_eq!(serve(&mut perm, &mut seam, arm, pid).status, PM_OK);
        seam.nets.clear();
        let reply = serve(&mut perm, &mut seam, Request { caps, ..launch_req() }, pid);
        assert_eq!((reply.status, reply.word0), (PM_OK, pid));
        let keep = netsockabi::NS_OP_KEEP;
        assert_eq!(seam.nets, [(0x66, keep, pid, 5), (0x66, keep, pid, 0)]);
        // FS v12: the old session's advisory locks move to the new one.
        assert_eq!(seam.lock_moves, [(0x40, 0x821, false), (0x40, 0x821, true)]);
        // A respawn refused after its session was cloned moves none: the
        // old image runs on with them.
        assert_eq!(serve(&mut perm, &mut seam, arm, pid).status, PM_OK);
        seam.fail_step = Some("late_grant");
        seam.cloned_from.clear();
        assert_ne!(serve(&mut perm, &mut seam, Request { caps, ..launch_req() }, pid).status, PM_OK);
        assert_eq!(seam.cloned_from, [0x40], "refused past the clone");
        assert_eq!(seam.lock_moves.len(), 2, "a refused execve keeps the old image's locks");

        // A failed lift ends the prepared FS clone without a commit.
        assert_eq!(serve(&mut perm, &mut seam, arm, pid).status, PM_OK);
        seam.fail_step = Some("start");
        assert_ne!(serve(&mut perm, &mut seam, Request { caps, ..launch_req() }, pid).status, PM_OK);
        assert_eq!(seam.lock_moves[2..], [(0x40, 0x821, false)]);
        assert!(perm.registry.by_pid(pid).is_some());
    }

    /// A service whose server ended for good (srv-init revoked its door)
    /// is absent: the launch goes on without it. A failing grant of any
    /// other kind still refuses the launch.
    #[test]
    fn a_revoked_service_door_is_an_absent_service() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files.push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        seam.fail_step = Some("gone_timer");
        assert_eq!(serve(&mut perm, &mut seam, launch_req(), 0xAA).status, PM_OK);
        seam.fail_step = Some("grant");
        assert_ne!(serve(&mut perm, &mut seam, launch_req(), 0xAA).status, PM_OK);
    }

    #[test]
    fn a_refused_respawn_unsuppresses_the_old_bind() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        let pid = reply.word0;
        let row0 = perm.registry.by_pid(pid).unwrap();
        let (task0, proc0) = (row0.task_id, row0.proc_cap);
        // Arm + a launch that refuses mid-load: the old bind's
        // suppression must come OFF (the old ctx's eventual death is a
        // death again).
        serve(
            &mut perm,
            &mut seam,
            Request {
                opcode: PM_OP_RESPAWN,
                tag: 3,
                arg: pid,
                arg2: 0,
                caps: [permabi::VOID_CAP; 4],
            },
            pid,
        );
        seam.load_refused = Some(0x1F3);
        let reply = serve(&mut perm, &mut seam, launch_req(), pid);
        assert_eq!(reply.status, permabi::PM_E_RESOURCES);
        // The binds, all on the old ctx's proc cap: the first
        // launch's watch, the suppression arm, the un-suppression.
        assert_eq!(
            seam.binds,
            vec![
                (proc0, pid),
                (proc0, pid | PM_DEATH_SUPPRESS),
                (proc0, pid)
            ]
        );
        // The old row keeps running — the honest execve failure word.
        assert!(perm.registry.by_pid(pid).is_some());
        assert_eq!(perm.registry.by_pid(pid).unwrap().task_id, task0);
    }

    #[test]
    fn an_unknown_opcode_and_a_void_authority_refuse_first() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        let bad = Request {
            opcode: u64::MAX,
            tag: 1,
            arg: 0,
            arg2: 0,
            caps: [1, 1, 1, 1],
        };
        assert_eq!(
            serve(&mut perm, &mut seam, bad, 0xAA).status,
            PM_E_BAD_OPCODE
        );
        // A LAUNCH without the FS cap or the purse: the request that
        // never armed the server.
        let bare = Request {
            opcode: PM_OP_LAUNCH,
            tag: 1,
            arg: 7,
            arg2: 9,
            caps: [permabi::VOID_CAP, 0x51, 0x62, 0x73],
        };
        assert_eq!(
            serve(&mut perm, &mut seam, bare, 0xAA).status,
            permabi::PM_E_NO_AUTHORITY
        );
        assert!(seam.log.is_empty());
    }

    /// v10: groups and sessions under POSIX's rules, group signals in
    /// the caller's realm, the default actions for a program without a
    /// runtime, group waits.
    #[test]
    fn groups_sessions_and_default_actions() {
        use permabi::{
            PM_DEATH_EXIT, PM_E_EXECD, PM_E_NO_AUTHORITY, PM_EXIT_SIGNALED, PM_OP_GETPGID, PM_OP_SETPGID,
            PM_OP_SETSID, PM_RUNTIME_POSIX, PM_SIGNAL_GROUP, PM_WAIT_FLAG_GROUP,
        };
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        let row = |brand, pid, pgid, sid, runtime| App {
            brand,
            pid,
            service: 0x1000 + pid,
            task_id: pid,
            proc_cap: 0x2000 + pid,
            granted_mask: 1,
            pgid,
            sid,
            runtime,
            ..Default::default()
        };
        // A console (0xC0, no row) started a shell 100 (a session
        // leader); the shell's children 101 (native) and 102 (libposix);
        // a stranger 200 started by another console.
        perm.registry.add(row(0xC0, 100, 100, 100, PM_RUNTIME_POSIX)).unwrap();
        perm.registry.add(row(100, 101, 100, 100, 0)).unwrap();
        perm.registry.add(row(100, 102, 100, 100, PM_RUNTIME_POSIX)).unwrap();
        perm.registry.add(row(0xC1, 200, 200, 200, PM_RUNTIME_POSIX)).unwrap();
        let req = |opcode, arg, arg2| Request { opcode, tag: 1, arg, arg2, caps: [permabi::VOID_CAP; 4] };
        let call = |perm: &mut Perm<'_>, seam: &mut FakeSeam, brand, opcode, arg, arg2| {
            serve(perm, seam, req(opcode, arg, arg2), brand)
        };
        // The shell moves 101 into a group of its own (a job).
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SETPGID, 101, 0), Reply::words(1, 101, 0));
        // The stranger can neither move the shell's child nor join its job.
        assert_eq!(call(&mut perm, &mut seam, 200, PM_OP_SETPGID, 101, 0).status, PM_E_NO_TASK);
        assert_eq!(call(&mut perm, &mut seam, 200, PM_OP_SETPGID, 0, 101).status, PM_E_NO_AUTHORITY);
        // A session leader keeps its group; a group leader makes no session.
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SETPGID, 0, 0).status, PM_E_NO_AUTHORITY);
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SETSID, 0, 0).status, PM_E_NO_AUTHORITY);
        // 102 back into the shell's group is fine; after an exec it is not.
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SETPGID, 102, 100).status, PM_OK);
        perm.registry.update(102, |a| a.execd = true);
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SETPGID, 102, 0).status, PM_E_EXECD);
        // The group's own word and the session's.
        assert_eq!(call(&mut perm, &mut seam, 102, PM_OP_GETPGID, 101, 0), Reply::words(1, 101, 0));
        assert_eq!(call(&mut perm, &mut seam, 102, PM_OP_GETPGID, 0, 1), Reply::words(1, 100, 0));
        assert_eq!(call(&mut perm, &mut seam, 102, PM_OP_GETPGID, 200, 0).status, PM_E_NO_TASK);
        // Outside any user session the realm is the POSIX session: the
        // stranger reaches nobody of the shell's.
        assert_eq!(call(&mut perm, &mut seam, 200, PM_OP_SIGNAL, 100, 10 | PM_SIGNAL_GROUP).status, PM_E_NO_AUTHORITY);
        // The console's Ctrl+C to the job: 101 has no runtime — the
        // manager ends it as killed by SIGINT; nothing on its door.
        assert_eq!(call(&mut perm, &mut seam, 0xC0, PM_OP_SIGNAL, 101, 2 | PM_SIGNAL_GROUP), Reply::words(1, 1, 0));
        assert_eq!(perm.registry.by_pid(101).unwrap().exit, Some(PM_DEATH_EXIT | PM_EXIT_SIGNALED | 2));
        // Nothing on 101's door; its launcher (a runtime) hears the death.
        assert_eq!(seam.doors, vec![(0x1000 + 100, permabi::pm_child_word(permabi::PM_CLD_KILLED, 2, 101))]);
        seam.doors.clear();
        // The shell's own group, SIGUSR1: both runtimes get the door word.
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SIGNAL, 0, 10 | PM_SIGNAL_GROUP), Reply::words(1, 2, 0));
        assert_eq!(seam.doors, vec![(0x1000 + 100, PM_SIGNAL_MARK | 10), (0x1000 + 102, PM_SIGNAL_MARK | 10)]);
        // The shell waits for its job: the reaped pid comes back.
        let keep = permabi::PM_WAIT_FLAG_KEEP;
        let w = call(&mut perm, &mut seam, 100, PM_OP_WAIT, 101, PM_WAIT_FLAG_GROUP | keep);
        assert_eq!(w, Reply::waited(1, 101, PM_DEATH_EXIT | PM_EXIT_SIGNALED | 2));
        let w = call(&mut perm, &mut seam, 100, PM_OP_WAIT, 101, PM_WAIT_FLAG_GROUP);
        assert_eq!(w, Reply::waited(1, 101, PM_DEATH_EXIT | PM_EXIT_SIGNALED | 2));
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_WAIT, 101, PM_WAIT_FLAG_GROUP).status, PM_E_NO_TASK);
        // Its own group's children live: nothing yet.
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_WAIT, 0, PM_WAIT_FLAG_GROUP), Reply::waited(1, 0, 0));
        // An ignored event drops, a blocked one waits on the door.
        perm.registry.update(102, |a| {
            a.runtime = 0;
            a.ignored = 1 << 14; // SIGTERM
            a.blocked = 1 << 1; // SIGINT
        });
        let n = seam.doors.len();
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SIGNAL, 102, 15).status, PM_OK);
        assert_eq!(seam.doors.len(), n);
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SIGNAL, 102, 2).status, PM_OK);
        assert_eq!(seam.doors.last(), Some(&(0x1000 + 102, PM_SIGNAL_MARK | 2)));
        assert!(perm.registry.by_pid(102).unwrap().exit.is_none());
        // A child that leaves: its own session and group.
        perm.registry.update(102, |a| a.runtime = PM_RUNTIME_POSIX);
        assert_eq!(call(&mut perm, &mut seam, 102, PM_OP_SETSID, 0, 0), Reply::words(1, 102, 0));
        let me = perm.registry.by_pid(102).unwrap();
        assert_eq!((me.pgid, me.sid), (102, 102));
        // Its launcher still reaches it across the session (a PTY's
        // master its setsid child); the stranger does not.
        seam.doors.clear();
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SIGNAL, 102, 10 | PM_SIGNAL_GROUP), Reply::words(1, 1, 0));
        assert_eq!(call(&mut perm, &mut seam, 200, PM_OP_SIGNAL, 102, 10 | PM_SIGNAL_GROUP).status, PM_E_NO_AUTHORITY);
        // Job control: 102's runtime stops it; the shell hears it and its
        // WUNTRACED wait reports it once; a continue the same way.
        use permabi::{PM_OP_STOPPED, PM_STATE_CONTINUED, PM_STATE_STOPPED, PM_WAIT_FLAG_CONTINUED, PM_WAIT_FLAG_STOPPED};
        seam.doors.clear();
        assert_eq!(call(&mut perm, &mut seam, 102, PM_OP_STOPPED, 20, 0).status, PM_OK);
        assert_eq!(seam.doors, vec![(0x1000 + 100, permabi::pm_child_word(permabi::PM_CLD_STOPPED, 20, 102))]);
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_WAIT, 102, 0), Reply::waited(1, 0, 0));
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_WAIT, 102, PM_WAIT_FLAG_STOPPED), Reply::waited(1, 1, PM_STATE_STOPPED | 20));
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_WAIT, 102, PM_WAIT_FLAG_STOPPED), Reply::waited(1, 0, 0));
        seam.doors.clear();
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SIGNAL, 102, 18).status, PM_OK);
        assert_eq!(
            seam.doors,
            vec![
                (0x1000 + 100, permabi::pm_child_word(permabi::PM_CLD_CONTINUED, 18, 102)),
                (0x1000 + 102, PM_SIGNAL_MARK | 18)
            ]
        );
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_WAIT, 0, PM_WAIT_FLAG_CONTINUED), Reply::waited(1, 102, PM_STATE_CONTINUED));
        // SIGKILL to a stopped child: a zombie as ever.
        assert_eq!(call(&mut perm, &mut seam, 102, PM_OP_STOPPED, 19, 0).status, PM_OK);
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_SIGNAL, 102, 9).status, PM_OK);
        assert_eq!(call(&mut perm, &mut seam, 100, PM_OP_WAIT, 102, PM_WAIT_FLAG_STOPPED), Reply::waited(1, 1, KILL_WORD));
    }

    /// v19: a thread ends its whole program, with the program's own code.
    /// The kernel's word for the killed task comes later and changes nothing.
    #[test]
    fn a_program_ends_itself_with_a_code() {
        use permabi::{PM_DEATH_EXIT, PM_OP_EXIT};
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        let row = |brand, pid| App { brand, pid, service: 0x1000 + pid, task_id: pid, proc_cap: 0x2000 + pid, ..Default::default() };
        perm.registry.add(row(0xC0, 100)).unwrap();
        perm.registry.add(row(100, 101)).unwrap();
        let mut call = |brand, opcode, arg, arg2| {
            serve(&mut perm, &mut seam, Request { opcode, tag: 1, arg, arg2, caps: [permabi::VOID_CAP; 4] }, brand)
        };
        // Only a program can end itself: the console is none.
        assert_eq!(call(0xC0, PM_OP_EXIT, 1, 0).status, permabi::PM_E_NO_AUTHORITY);
        assert_eq!(call(101, PM_OP_EXIT, 0x1_07, 0).status, PM_OK);
        assert_eq!(call(101, PM_OP_EXIT, 9, 0).status, PM_OK);
        assert_eq!(call(100, PM_OP_WAIT, 101, 0), Reply::waited(1, 1, PM_DEATH_EXIT | 7));
        assert_eq!(call(100, PM_OP_STATUS, 100, 0).status, call(0xC0, PM_OP_STATUS, 101, 0).status);
        assert_eq!(seam.log.iter().filter(|l| l.contains("destroy")).count(), 1);
    }

    /// v10: an orphaned group — its terminal stops are marked, and the
    /// death of the last link outside it sends its stopped members
    /// SIGHUP, then SIGCONT.
    #[test]
    fn an_orphaned_group_is_hung_up_and_continued() {
        use permabi::{PM_OP_STOPPED, PM_RUNTIME_POSIX, PM_SIGNAL_ORPHANED};
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        let row = |brand, pid, pgid, sid| App {
            brand,
            pid,
            service: 0x1000 + pid,
            task_id: pid,
            proc_cap: 0x2000 + pid,
            granted_mask: 1,
            pgid,
            sid,
            runtime: PM_RUNTIME_POSIX,
            ..Default::default()
        };
        // A shell 100 (session leader) and its job 101 in group 101: the
        // shell links the job's group to the session — not orphaned.
        perm.registry.add(row(0xC0, 100, 100, 100)).unwrap();
        perm.registry.add(row(100, 101, 101, 100)).unwrap();
        assert!(!perm.registry.orphaned(101));
        assert!(perm.registry.orphaned(100), "a login shell's group: its parent is outside");
        let req = |opcode, arg, arg2| Request { opcode, tag: 1, arg, arg2, caps: [permabi::VOID_CAP; 4] };
        assert_eq!(serve(&mut perm, &mut seam, req(PM_OP_SIGNAL, 101, 20), 100).status, PM_OK);
        assert_eq!(seam.doors.last(), Some(&(0x1000 + 101, PM_SIGNAL_MARK | 20)));
        // The job stops; the shell dies: the job's group is orphaned with
        // a stopped member — SIGHUP, then SIGCONT.
        assert_eq!(serve(&mut perm, &mut seam, req(PM_OP_STOPPED, 20, 0), 101).status, PM_OK);
        seam.doors.clear();
        let shell = perm.registry.by_pid(100).unwrap();
        end_row(&mut perm, &mut seam, shell, KILL_WORD).unwrap();
        assert_eq!(seam.doors, vec![(0x1000 + 101, PM_SIGNAL_MARK | 1), (0x1000 + 101, PM_SIGNAL_MARK | 18)]);
        assert!(perm.registry.orphaned(101));
        // From now on a terminal stop to it carries the orphan mark.
        seam.doors.clear();
        let job = perm.registry.by_pid(101).unwrap();
        deliver(&mut perm, &mut seam, job, 20).unwrap();
        assert_eq!(seam.doors, vec![(0x1000 + 101, PM_SIGNAL_MARK | 20 | PM_SIGNAL_ORPHANED)]);
    }

    /// The v3 signal word: the delivery rides the app's OWN door (the
    /// channel the pid names), the number the low bits of the marked
    /// word; a foreign brand's pid is nobody's (NO_TASK).
    #[test]
    fn the_signal_word_rides_the_apps_own_door() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let launched = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        let pid = launched.word0;
        perm.registry.update(pid, |a| a.runtime = permabi::PM_RUNTIME_POSIX);
        // The word: SIGUSR2 (12) onto the door the pid names.
        let req = Request {
            opcode: PM_OP_SIGNAL,
            tag: 2,
            arg: pid,
            arg2: 12,
            caps: [permabi::VOID_CAP; 4],
        };
        let reply = serve(&mut perm, &mut seam, req, 0xAA);
        assert_eq!(reply.status, PM_OK);
        assert_eq!(seam.doors, vec![(0x100, permabi::PM_SIGNAL_MARK | 12)]);
        // The existence probe (sig 0): the plain success, no door word.
        let probe = Request {
            opcode: PM_OP_SIGNAL,
            tag: 3,
            arg: pid,
            arg2: 0,
            caps: [permabi::VOID_CAP; 4],
        };
        assert_eq!(serve(&mut perm, &mut seam, probe, 0xAA).status, PM_OK);
        assert_eq!(seam.doors.len(), 1);
        // A foreign brand's pid: NO_TASK (the pid is not authority).
        let foreign = Request {
            opcode: PM_OP_SIGNAL,
            tag: 4,
            arg: pid,
            arg2: 12,
            caps: [permabi::VOID_CAP; 4],
        };
        assert_eq!(
            serve(&mut perm, &mut seam, foreign, 0xBB).status,
            permabi::PM_E_NO_TASK
        );
        // SIGKILL routes the destroy lever: the row retires, the parked
        // waiters wake (the badge the dead pid).
        perm.waits.register(0xAA, pid, 0x55).unwrap();
        let kill = Request {
            opcode: PM_OP_SIGNAL,
            tag: 5,
            arg: pid,
            arg2: 9,
            caps: [permabi::VOID_CAP; 4],
        };
        assert_eq!(serve(&mut perm, &mut seam, kill, 0xAA).status, PM_OK);
        assert_eq!(seam.log.last(), Some(&"destroy"));
        assert_eq!(seam.wakes, vec![(0x55, pid)]);
        assert!(perm.waits.is_empty());
        assert_eq!(perm.registry.by_pid(pid).map(|a| a.exit), Some(Some(KILL_WORD)), "a zombie for the WAIT");
    }

    /// The v8 cross-box signal (2026-12-12): a conveyed proc reference
    /// is its own authority — a foreign brand signals (and kills) the
    /// app it holds a reference to; a forged reference is nobody's;
    /// the conveyance is spent either way.
    #[test]
    fn a_conveyed_proc_cap_signals_across_brands() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let launched = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        let pid = launched.word0;
        perm.registry.update(pid, |a| a.runtime = permabi::PM_RUNTIME_POSIX);
        let lever = 0x99; // the fake load's proc lever (load_suspended)
        const REF: u64 = 0x9100;
        const VOID: [u64; 4] = [permabi::VOID_CAP; 4];
        // The foreign brand's pid alone is still nobody's.
        let bare = Request { opcode: PM_OP_SIGNAL, tag: 2, arg: pid, arg2: 12, caps: VOID };
        assert_eq!(
            serve(&mut perm, &mut seam, bare, 0xBB).status,
            permabi::PM_E_NO_TASK
        );
        // The conveyed reference IS authority: the door word lands,
        // the reference is spent (the hygiene log).
        seam.proc_refs.push((REF, lever));
        let sig = Request { opcode: PM_OP_SIGNAL, tag: 3, arg: 0, arg2: 12, caps: [REF, permabi::VOID_CAP, permabi::VOID_CAP, permabi::VOID_CAP] };
        assert_eq!(serve(&mut perm, &mut seam, sig, 0xBB).status, PM_OK);
        assert_eq!(seam.doors, vec![(0x100, permabi::PM_SIGNAL_MARK | 12)]);
        assert!(seam.drops.contains(&REF));
        // One conveyance, one signal: the spent reference names
        // nothing on the second attempt.
        let again = Request { opcode: PM_OP_SIGNAL, tag: 4, arg: 0, arg2: 12, caps: [REF, permabi::VOID_CAP, permabi::VOID_CAP, permabi::VOID_CAP] };
        assert_eq!(
            serve(&mut perm, &mut seam, again, 0xBB).status,
            permabi::PM_E_NO_TASK
        );
        assert_eq!(seam.doors.len(), 1);
        // A forged reference (never armed): NO_TASK, dropped too.
        let forged = Request { opcode: PM_OP_SIGNAL, tag: 5, arg: 0, arg2: 12, caps: [0x777, permabi::VOID_CAP, permabi::VOID_CAP, permabi::VOID_CAP] };
        assert_eq!(
            serve(&mut perm, &mut seam, forged, 0xBB).status,
            permabi::PM_E_NO_TASK
        );
        assert!(seam.drops.contains(&0x777));
        // A fresh conveyance: the existence probe (sig 0) answers OK
        // without a door word.
        seam.proc_refs.push((REF, lever));
        let probe = Request { opcode: PM_OP_SIGNAL, tag: 6, arg: 0, arg2: 0, caps: [REF, permabi::VOID_CAP, permabi::VOID_CAP, permabi::VOID_CAP] };
        assert_eq!(serve(&mut perm, &mut seam, probe, 0xBB).status, PM_OK);
        assert_eq!(seam.doors.len(), 1);
        // SIGKILL by cap routes the destroy lever: the row retires,
        // the parked waiters wake (the badge the dead pid).
        seam.proc_refs.push((REF, lever));
        perm.waits.register(0xAA, pid, 0x55).unwrap();
        let kill = Request { opcode: PM_OP_SIGNAL, tag: 7, arg: 0, arg2: 9, caps: [REF, permabi::VOID_CAP, permabi::VOID_CAP, permabi::VOID_CAP] };
        assert_eq!(serve(&mut perm, &mut seam, kill, 0xBB).status, PM_OK);
        assert_eq!(seam.log.last(), Some(&"destroy"));
        assert_eq!(seam.wakes, vec![(0x55, pid)]);
        assert!(perm.waits.is_empty());
        assert_eq!(perm.registry.by_pid(pid).map(|a| a.exit), Some(Some(KILL_WORD)), "a zombie for the WAIT");
    }

    /// The v3 parked wait: a live child plus a conveyed wake handle
    /// registers — the reply answers `PM_WAIT_PARKED` (the word a v2
    /// server never says); a full table falls back to the poll word; a
    /// zombie answers the plain reap (the handle drops, the hygiene
    /// word).
    #[test]
    fn the_parked_wait_registers_and_marks_the_reply() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let launched = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        let pid = launched.word0;
        // The park registration: the wake handle rides caps[0].
        let req = Request {
            opcode: PM_OP_WAIT,
            tag: 6,
            arg: pid,
            arg2: permabi::PM_WAIT_FLAG_PARK,
            caps: [
                0x55,
                permabi::VOID_CAP,
                permabi::VOID_CAP,
                permabi::VOID_CAP,
            ],
        };
        let reply = serve(&mut perm, &mut seam, req, 0xAA);
        assert_eq!(reply.status, PM_OK);
        assert_eq!(reply.word0, 0, "the child lives");
        assert_eq!(
            reply.word1,
            permabi::PM_WAIT_PARKED,
            "the registered-park marker"
        );
        assert_eq!(perm.waits.len(), 1);
        // No handle conveyed: the plain v2 poll word.
        let bare = Request {
            opcode: PM_OP_WAIT,
            tag: 7,
            arg: pid,
            arg2: permabi::PM_WAIT_FLAG_PARK,
            caps: [permabi::VOID_CAP; 4],
        };
        let bare_reply = serve(&mut perm, &mut seam, bare, 0xAA);
        assert_eq!(bare_reply.word1, 0, "the fallback poll word");
        // The zombie's reap: the death stored, the plain reaped reply.
        perm.registry.set_exit(pid, (1 << 60) | 3);
        let reaper = Request {
            opcode: PM_OP_WAIT,
            tag: 8,
            arg: pid,
            arg2: 0,
            caps: [permabi::VOID_CAP; 4],
        };
        let reaped = serve(&mut perm, &mut seam, reaper, 0xAA);
        assert_eq!(reaped.word0, 1);
        assert_eq!(reaped.word1, (1 << 60) | 3);
        assert_eq!(perm.registry.len(), 0);
    }

    #[test]
    fn stop_only_wait_does_not_park_on_an_exited_child() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        perm.registry.add(App {
            brand: 100, pid: 101, task_id: 101, exit: Some(permabi::PM_DEATH_EXIT),
            ..Default::default()
        }).unwrap();
        let req = Request {
            opcode: PM_OP_WAIT,
            tag: 1,
            arg: 101,
            arg2: permabi::PM_WAIT_FLAG_PARK | permabi::PM_WAIT_FLAG_STOPPED | permabi::PM_WAIT_FLAG_NO_EXITED,
            caps: [0x55, VOID_CAP, VOID_CAP, VOID_CAP],
        };
        assert_eq!(serve(&mut perm, &mut seam, req, 100).status, PM_E_NO_TASK);
        assert_eq!(serve(&mut perm, &mut seam, Request { arg: 0, ..req }, 100).status, PM_E_NO_TASK);
        assert_eq!(perm.waits.len(), 0);
        assert!(perm.registry.by_pid(101).is_some(), "an exit wait may still reap it");
    }

    #[test]
    fn a_full_registry_refuses_and_destroys_the_launched_app() {
        let mut apps = Apps::new();
        for i in 0..crate::registry::APPS_MAX as u64 {
            apps.add(crate::registry::App {
                brand: 0xEE + (i / crate::registry::BRAND_APPS_MAX as u64),
                pid: 0x100 + i,
                service: 0x300 + i,
                task_id: 0x100 + i,
                proc_cap: 0,
                auth_session: 0,
                granted_mask: 0,
                exit: None,
                name: [0; 16],
                fs_session: 0,
                app_pool: 0, ..Default::default()
            })
            .unwrap();
        }
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.files
            .push((9, signed_sidecar(MANIFEST, b"image bytes")));
        seam.images.push((7, image_digest(b"image bytes")));
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        assert_eq!(reply.status, PM_E_TABLE_FULL);
        let conveyed = launch_req().caps;
        assert_eq!(seam.drops.len(), 2 + conveyed.len(), "the channel and launcher view are released");
        assert!(seam.drops.ends_with(&conveyed));
        assert_eq!(
            seam.log.last(),
            Some(&"destroy"),
            "the untracked app is destroyed"
        );
        assert_eq!(apps.len(), crate::registry::APPS_MAX);
    }

    // ---------------------------------------------------------------
    // The watch plane (v6)
    // ---------------------------------------------------------------

    const SERVER: u64 = 0xBB;
    const SINK_CAP: u64 = 0x900;
    const SINK_BADGE: u64 = permabi::PM_WATCH_SINK_BADGE | 0x2A;

    fn live_app(apps: &mut Apps, pid: u64) {
        apps.add(App {
            brand: 0xAA,
            pid,
            service: 0x97,
            task_id: pid + 0x100,
            proc_cap: pid + 0x200,
            auth_session: 0,
            granted_mask: 1,
            exit: None,
            name: [0; 16],
            fs_session: 0,
            app_pool: 0, ..Default::default()
        })
        .unwrap();
    }

    fn req(opcode: u64, arg: u64, caps: [u64; 4]) -> Request {
        Request { opcode, tag: 3, arg, arg2: 0, caps }
    }

    /// The client asks a ticket (badge = its pid), the server redeems.
    fn arm_watch(perm: &mut Perm<'_>, seam: &mut FakeSeam, pid: u64) -> Reply {
        let t = serve(perm, seam, req(PM_OP_WATCH_TICKET, 0, [VOID_CAP; 4]), pid);
        assert_eq!(t.status, PM_OK);
        assert_eq!(t.word0, pid);
        seam.sinks.push((SINK_CAP, SINK_BADGE));
        serve(perm, seam, req(PM_OP_WATCH, 0, [t.proc_cap, SINK_CAP, VOID_CAP, VOID_CAP]), SERVER)
    }

    #[test]
    fn a_redeemed_ticket_attests_the_pid_and_a_kill_reaches_the_sink() {
        let mut apps = Apps::new();
        live_app(&mut apps, 0x1001);
        let (mut pending, mut waits) = (ArgvStore::new(), PendingWaits::new());
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        let w = arm_watch(&mut perm, &mut seam, 0x1001);
        assert_eq!(w.status, PM_OK);
        assert_eq!(w.word0, 0x1001, "the keeper attests who opened the session");
        assert!(seam.events.is_empty(), "armed, quiet");
        // The launching session kills the app: the event leaves in the
        // same pass, the sink reference is released.
        let k = serve(&mut perm, &mut seam, req(PM_OP_KILL, 0x1001, [VOID_CAP; 4]), 0xAA);
        assert_eq!(k.status, PM_OK);
        assert_eq!(seam.events, vec![(SINK_CAP, crate::watch::KILL_WORD)]);
        assert!(seam.drops.contains(&SINK_CAP));
        assert_eq!(perm.watches.watch_count(), 0);
    }

    #[test]
    fn a_forged_ticket_is_refused_and_both_caps_are_spent() {
        let mut apps = Apps::new();
        live_app(&mut apps, 0x1001);
        let (mut pending, mut waits) = (ArgvStore::new(), PendingWaits::new());
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        seam.sinks.push((SINK_CAP, SINK_BADGE));
        // A client's own channel under a ticket-looking badge: CAP_SAME
        // says no.
        let w = serve(&mut perm, &mut seam, req(PM_OP_WATCH, 0, [0x777, SINK_CAP, VOID_CAP, VOID_CAP]), SERVER);
        assert_eq!(w.status, PM_E_BAD_TICKET);
        assert!(seam.drops.contains(&0x777) && seam.drops.contains(&SINK_CAP));
        assert_eq!(perm.watches.watch_count(), 0);
    }

    #[test]
    fn a_ticket_redeems_once() {
        let mut apps = Apps::new();
        live_app(&mut apps, 0x1001);
        let (mut pending, mut waits) = (ArgvStore::new(), PendingWaits::new());
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        let t = serve(&mut perm, &mut seam, req(PM_OP_WATCH_TICKET, 0, [VOID_CAP; 4]), 0x1001);
        seam.sinks.push((SINK_CAP, SINK_BADGE));
        // The fake "re-mints" the same cap word as if the reference were
        // still held: the table row is gone after the first redeem.
        let first = serve(&mut perm, &mut seam, req(PM_OP_WATCH, 0, [t.proc_cap, SINK_CAP, VOID_CAP, VOID_CAP]), SERVER);
        assert_eq!(first.status, PM_OK);
        seam.tickets.push((t.proc_cap, 1));
        let again = serve(&mut perm, &mut seam, req(PM_OP_WATCH, 0, [t.proc_cap, 0x901, VOID_CAP, VOID_CAP]), SERVER);
        assert_eq!(again.status, PM_E_BAD_TICKET);
    }

    #[test]
    fn only_a_live_app_gets_a_ticket_on_itself() {
        let mut apps = Apps::new();
        live_app(&mut apps, 0x1001);
        let (mut pending, mut waits) = (ArgvStore::new(), PendingWaits::new());
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        // A session that is no app (its badge names no row).
        let r = serve(&mut perm, &mut seam, req(PM_OP_WATCH_TICKET, 0, [VOID_CAP; 4]), 0xAA);
        assert_eq!(r.status, PM_E_NO_TASK);
        // A zombie is no client either.
        perm.registry.set_exit(0x1001, permabi::PM_DEATH_EXIT);
        let z = serve(&mut perm, &mut seam, req(PM_OP_WATCH_TICKET, 0, [VOID_CAP; 4]), 0x1001);
        assert_eq!(z.status, PM_E_NO_TASK);
        assert!(seam.tickets.is_empty());
    }

    #[test]
    fn a_sink_outside_the_namespace_and_quiesce_are_refused() {
        let mut apps = Apps::new();
        live_app(&mut apps, 0x1001);
        let (mut pending, mut waits) = (ArgvStore::new(), PendingWaits::new());
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        // QUIESCE is tier H's word: refused in v6, nothing armed.
        let t = serve(&mut perm, &mut seam, req(PM_OP_WATCH_TICKET, 0, [VOID_CAP; 4]), 0x1001);
        let q = serve(&mut perm, &mut seam, req(PM_OP_WATCH, permabi::PM_WATCH_FLAG_QUIESCE, [t.proc_cap, SINK_CAP, VOID_CAP, VOID_CAP]), SERVER);
        assert_eq!(q.status, PM_E_BAD_FLAGS);
        // A sink whose badge lacks the namespace bit: a client door
        // could forge words under such a badge — refused.
        let t = serve(&mut perm, &mut seam, req(PM_OP_WATCH_TICKET, 0, [VOID_CAP; 4]), 0x1001);
        seam.sinks.push((0x902, 0x2A));
        let b = serve(&mut perm, &mut seam, req(PM_OP_WATCH, 0, [t.proc_cap, 0x902, VOID_CAP, VOID_CAP]), SERVER);
        assert_eq!(b.status, PM_E_BAD_TICKET);
        assert!(seam.drops.contains(&0x902));
        assert_eq!(perm.watches.watch_count(), 0);
    }

    #[test]
    fn only_the_redeeming_brand_unwatches() {
        let mut apps = Apps::new();
        live_app(&mut apps, 0x1001);
        let (mut pending, mut waits) = (ArgvStore::new(), PendingWaits::new());
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        let w = arm_watch(&mut perm, &mut seam, 0x1001);
        let foreign = serve(&mut perm, &mut seam, req(PM_OP_UNWATCH, w.word1, [VOID_CAP; 4]), 0xCC);
        assert_eq!(foreign.status, PM_E_NO_TASK);
        let own = serve(&mut perm, &mut seam, req(PM_OP_UNWATCH, w.word1, [VOID_CAP; 4]), SERVER);
        assert_eq!(own.status, PM_OK);
        assert!(seam.drops.contains(&SINK_CAP));
        // Unwatched: a later kill sends nothing.
        serve(&mut perm, &mut seam, req(PM_OP_KILL, 0x1001, [VOID_CAP; 4]), 0xAA);
        assert!(seam.events.is_empty());
    }

    #[test]
    fn the_process_view_lists_every_brand_and_reads_cpu_and_name() {
        let mut apps = Apps::new();
        live_app(&mut apps, 0x1001);
        apps.add(App {
            brand: 0xCC,
            pid: 0x1002,
            service: 0x98,
            task_id: 0x1102,
            proc_cap: 0x40,
            auth_session: 0,
            granted_mask: 2,
            exit: Some(1 << 60),
            name: crate::registry::app_name(b"/system/binaries/nethack\0-u\0\0"),
            fs_session: 0,
            app_pool: 0, ..Default::default()
        })
        .unwrap();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        // The walk: both brands' apps, the caller's own marked.
        let first = serve(&mut perm, &mut seam, req(permabi::PM_OP_LIST, 0, [VOID_CAP; 4]), 0xAA);
        assert_eq!(first.word0, 0x1001);
        assert!(first.word1 & permabi::PM_LIST_ALIVE != 0 && first.word1 & permabi::PM_LIST_MINE != 0);
        let second = serve(&mut perm, &mut seam, req(permabi::PM_OP_LIST, first.word1 & 0xFFFF_FFFF, [VOID_CAP; 4]), 0xAA);
        assert_eq!(second.word0, 0x1002);
        assert_eq!(second.word1 & (permabi::PM_LIST_ALIVE | permabi::PM_LIST_MINE), 0, "a foreign zombie");
        let end = serve(&mut perm, &mut seam, req(permabi::PM_OP_LIST, second.word1 & 0xFFFF_FFFF, [VOID_CAP; 4]), 0xAA);
        assert_eq!(end.word0, 0);
        // INFO: the run time through the seam, the name's 16 bytes.
        let mut info = req(permabi::PM_OP_INFO, 0x1001, [VOID_CAP; 4]);
        let cpu = serve(&mut perm, &mut seam, info, 0xAA);
        assert_eq!((cpu.word0, cpu.word1), ((0x1001 + 0x200) * 10, 1));
        info.arg = 0x1002;
        info.arg2 = permabi::PM_INFO_NAME;
        let name = serve(&mut perm, &mut seam, info, 0xAA);
        assert_eq!(&name.word0.to_le_bytes(), b"nethack\0");
        assert_eq!(name.word1, 0);
        info.arg2 = 7;
        assert_eq!(serve(&mut perm, &mut seam, info, 0xAA).status, permabi::PM_E_BAD_FLAGS);
        // KILL stays brand-scoped: the view is not authority.
        let kill = serve(&mut perm, &mut seam, req(permabi::PM_OP_KILL, 0x1002, [VOID_CAP; 4]), 0xAA);
        assert_eq!(kill.status, PM_E_NO_TASK);
    }

    #[test]
    fn launch_reserves_stack_growth_against_the_runtime_pool() {
        let image = b"image bytes";
        for subpool in [Some(0x300), None] {
            let mut apps = Apps::new();
            let mut pending = ArgvStore::new();
            let mut waits = PendingWaits::new();
            let mut perm = state(&mut apps, &mut pending, &mut waits);
            let mut seam = FakeSeam::new();
            seam.app_pool = subpool;
            seam.files.push((9, signed_sidecar(MANIFEST, image)));
            seam.images.push((7, image_digest(image)));
            let request = launch_req();
            assert_eq!(serve(&mut perm, &mut seam, request, 0xAA).status, PM_OK);
            assert_eq!(
                seam.stack_reserves,
                vec![(0x99, subpool.unwrap_or(request.caps[1]), 0x2000)]
            );
        }
    }

    #[test]
    fn launch_forwards_manifest_lib_pins_to_load_suspended() {
        let mut apps = Apps::new();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut perm = state(&mut apps, &mut pending, &mut waits);
        let mut seam = FakeSeam::new();
        let manifest = b"<app name=\"dyn\"><grant service=\"fs\"/><lib name=\"libsmoke.so\" pin=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"/></app>";
        let image = b"fake-dyn-image";
        seam.files.push((9, signed_sidecar(manifest, image)));
        seam.images.push((7, image_digest(image)));
        let reply = serve(&mut perm, &mut seam, launch_req(), 0xAA);
        assert_eq!(reply.status, PM_OK);
        assert_eq!(seam.seen_libs.len(), 1);
        assert_eq!(seam.seen_libs[0].name(), b"libsmoke.so");
        assert_eq!(seam.seen_libs[0].pin[0], 0x01);
        assert_eq!(seam.seen_libs[0].pin[31], 0xef);
    }

}
