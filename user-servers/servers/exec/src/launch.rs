//! The launch pipeline (docs/servers.md §14): sidecar read → split →
//! parse → signature gate → grant plan → the suspended load (the nomad
//! loader's segments-and-stack discipline, in-process — the srv-dev
//! load stage's shape) → the endowment grants (`CAP_MINT_INTO` into
//! the child's fresh table) → the birth blob's bake (the process
//! round's W2) → the keeper designation → the lift (the tranche bake
//! + `TASK_CREATE` + `TASK_CTX_CREATE` + `TASK_CTX_REGS` +
//! `TASK_START`) → the death watch **on the live ctx** (W1's own
//! order — the bind needs the context, never the AS handle). Every
//! kernel effect rides a seam so the host tests pin the exact order;
//! the composition root's real seam wraps the libnomad syscalls — the
//! seam's method vocabulary is the old spawn pipeline's (the srv-dev
//! transport's stance: the pinned order is the port's, the syscalls
//! under it are nomad's).
//!
//! The sequence (the dev-plane spawn pipeline's sibling, the
//! differences named):
//!
//! ```text
//! read sidecar (the caller's FS session)   → one page, PM_E_BAD_HANDLE
//! split + parse + plan                     → PM_E_BAD_MANIFEST / PM_E_NO_SERVICE
//! load_object (suspended, the caller's     → task_id, entry, stack_top,
//!   purse; the gate rides the pipeline's     proc cap — the digest is
//!   own verifier seam: the signature         checked BEFORE the first
//!   verdict → PM_E_SIGNATURE)                map
//! IPC_CHANNEL_CREATE                       the app's service channel
//!                                           — its cap-slot index IS
//!                                           the pid (W1: the reply's
//!                                           word, the doorbell
//!                                           badge, the death word's
//!                                           badge — one number,
//!                                           three homes)
//! CAP_MINT_INTO            [+0] the app's own AS cap (ROLE_SELF_AS)
//! CAP_MINT_INTO            [+1] its service doorbell, BADGED with the
//!                                  pid (getpid answers what fork saw)
//! CAP_MINT_INTO (DELEGATE) [+2] its pool — a derivation of the
//!                                  CONVEYED purse (the app's wallet is
//!                                  the session's gift, revocable whole)
//! per planned service       [+3..] CAP_MINT_INTO under the conveyed
//!                                  cap (ROLE_SERVICE — the derivation
//!                                  of the session's cap: the ceiling,
//!                                  by construction)
//! CAP_MINT_INTO            [+4] the MANAGER's own service doorbell,
//!                                  badged with the pid — the process
//!                                  birthright (W1's other half: the
//!                                  app may ASK; the purse and the
//!                                  registry gate the asking)
//! the birth blob            W2: one frame from the manager's pool,
//!                                  baked, mapped at the loader's
//!                                  ARGV_VA, a ROLE_ARGV tranche entry
//!                                  (argv\0\0envp\0\0fd-map — OPAQUE
//!                                  bytes, the child's birth parses)
//! SYS_KEEPER_SET            the manager becomes the app's keeper
//! TASK_START                the lift (the tranche page is arg0)
//! TASK_EXIT_BIND            the death watch ON THE CTX, badged with
//!                                  the pid (W1: the word arrives
//!                                  pre-badged — the reap keys on it)
//! ```
//!
//! A failure after the load destroys the half-built task (the
//! destroy-with-revocation unwinds its whole cost); the app's registry
//! row is the caller's to add (the dispatcher does — after the lift,
//! so a refused registry never orphans a running app).

use permabi::{Request, VOID_CAP};
use permgate::{GateOracle, GateRequest};

use crate::manifest::{parse, split};
use crate::policy::GrantPlan;
use crate::registry::App;

/// The birthright's service-endpoint brand (permabi's word).
use permabi::APP_SERVICE_BRAND;

/// The seam's mint-rights marker words — the birthright vocabulary
/// the pipeline speaks (the host tests pin the order; the Real adapter
/// translates each onto a nomad `Rights` set — the srv-dev transport's
/// `rights` module's stance).
pub mod rights {
    /// The delegable mint (the app's pool: the child may draw from
    /// the conveyed purse, never re-cut — nomad pools do not cut).
    pub const DELEGATE: u64 = 2;
}

/// Why a suspended load refused — the gate's word is the oracle's
/// own; every other refusal is the load's raw word (the pipeline
/// already destroyed the half-built task).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadRefusal {
    /// The gate refused (wrong key, tampered bytes, a missing tail —
    /// or the consult itself failed closed) — the digest was checked
    /// before the first map.
    Gate,
    /// A load or kernel step refused; the word is the raw detail.
    Other(u64),
}

/// The watch plane's gap word (a seam with no anchor: no tickets).
pub const WATCH_GAP: u64 = 0x2009;

/// The kernel-effect seam: one method per effect the launch drives
/// (plus the sidecar read), so host tests pin the order. The method
/// vocabulary is the old spawn pipeline's (the srv-dev transport's
/// stance — the pinned ORDER/ARGS semantics are the port's contract);
/// the real implementation wraps the libnomad syscalls (the nomad
/// loader's discipline), the tests script the world.
pub trait LaunchSeam {
    /// Takes the request's per-launch conveyance — the FS session cap
    /// and the purse every read and frame bills. The real seam
    /// overrides this (the composition root's arming point); the
    /// default is the identity (the scripted tests carry their own
    /// worlds). Called once per `LAUNCH`, after the shape check and
    /// before any effect — so the pinned effect order never moves.
    fn armed(&mut self, _fs_cap: u64, _purse: u64) {}
    /// Copy a running caller into a new suspended address space.
    fn fork_space(&mut self, _source: u64, _pool: u64, _linked: bool) -> Result<u64, (u64, u64)> {
        Err((permabi::PM_E_FORK_UNSUPPORTED, 0))
    }

    /// Clone the FS view and its live handle numbers.
    fn fork_fs(&mut self, _source: u64) -> Result<u64, u64> {
        Err(permabi::PM_E_FORK_UNSUPPORTED)
    }

    /// Configure the calling thread's child continuation and start it.
    fn fork_start(
        &mut self, _proc: u64, _entry: u64, _frame: u64, _tls: u64, _death: u64, _pid: u64,
    ) -> Result<(), u64> {
        Err(permabi::PM_E_FORK_UNSUPPORTED)
    }

    /// Reads one file of the caller's session into `out` — `Ok(len)`
    /// is the file's whole byte length (short files stay short; a
    /// longer-than-`out` file truncates, the caller's budget is the
    /// sidecar page). `Err(detail)` is the read's refusal word.
    fn read_file(&mut self, handle: u64, out: &mut [u8]) -> Result<usize, u64>;
    /// `XGET`: the named fork of the file at `handle` (the caller's FS
    /// session), into `out`. `Err(detail)` when absent or refused.
    /// Default: absent (a seam that predates forks).
    fn read_fork(&mut self, _handle: u64, _name: &str, _out: &mut [u8]) -> Result<usize, u64> {
        Err(0x1F3)
    }
    /// `IPC_CHANNEL_CREATE`: a fresh channel (the app's service
    /// channel; the brand is the badge of the sender the grants mint —
    /// a channel itself carries none). Returns the receiver cap id.
    fn endpoint_create(&mut self, brand: u64) -> Result<u64, u64>;
    /// `CAP_MINT` / `CAP_MINT_INTO`: derives from `src` into
    /// `receiver`'s space with `rights` (the seam's marker
    /// vocabulary, see [`rights`]); returns the id there (`receiver`
    /// 0 = the caller's own space).
    fn cap_mint(&mut self, receiver: u64, src: u64, rights: u64) -> Result<u64, u64>;
    /// `CAP_MINT_INTO`: derives a `brand`ed sender of the conveyed
    /// channel into `receiver`'s space (the service grants — the
    /// derivation of the session's conveyed cap).
    fn manager_grant(&mut self, receiver: u64, sender: u64, pid: u64) -> Result<u64, u64> {
        self.endpoint_grant(receiver, sender, pid)
    }

    /// Grant an explicitly conveyed console sender (a terminal or a
    /// pad session) into the child's tranche under `role`.
    fn console_grant(&mut self, _receiver: u64, _sender: u64, _role: u64) -> Result<(), u64> {
        Err(0)
    }

    /// v11: the pipe effects ([`crate::pipes::PipeSeam`]); `None` — this
    /// seam makes no pipes (`PIPE_CREATE` refuses).
    fn pipe_seam(&mut self) -> Option<&mut dyn crate::pipes::PipeSeam> {
        None
    }

    /// v14: the shared memory effects ([`crate::memfds::MemfdSeam`]);
    /// `None` — this seam makes none (`MEMFD_CREATE` refuses).
    fn memfd_seam(&mut self) -> Option<&mut dyn crate::memfds::MemfdSeam> {
        None
    }

    /// v11: a capability the child gets as a descriptor ([`FdGrant`]),
    /// into its tranche under `PIPE_ROLE_FD_CAP`.
    fn fd_cap_grant(&mut self, _receiver: u64, _grant: &FdGrant) -> Result<(), u64> {
        Err(0)
    }

    fn endpoint_grant(&mut self, receiver: u64, conveyed: u64, brand: u64) -> Result<u64, u64>;

    /// v17: a sender of a desktop's door (a channel the manager owns)
    /// under `brand`. Never the receiving end: that one is the desktop's.
    fn desk_sender_grant(&mut self, receiver: u64, door: u64, brand: u64) -> Result<u64, u64> {
        self.endpoint_grant(receiver, door, brand)
    }

    /// v17: a door the login screen conveyed for the desktop (the screen's
    /// master, the seat's owner), as a service under its own brand.
    fn desk_service_grant(&mut self, _receiver: u64, _sender: u64) -> Result<(), u64> {
        Err(0)
    }
    /// The keeper designation: `start_cap` becomes the task named by
    /// `proc`'s keeper (nomad's fault plane — see the module's gap
    /// notes).
    fn keeper_set(&mut self, proc: u64, start_cap: u64) -> Result<(), u64>;
    /// The **birth blob's bake** (W2): `blob`'s bytes into one page
    /// frame drawn from the manager's own pool, written through the
    /// copy window, mapped read-only into `receiver`'s space at the
    /// loader's `ARGV_VA`, and a `ROLE_ARGV` tranche entry pushed for
    /// the lift's bake (badge = the byte length, aux = the VA; the
    /// bytes are OPAQUE — argv\0\0envp\0\0fd-map, the child's birth
    /// parses).
    fn argv_bake(&mut self, receiver: u64, blob: &[u8]) -> Result<(), u64>;
    /// The death watch on a context that exists: `TASK_EXIT_BIND`,
    /// badged with the caller's word. A new child's is bound by
    /// [`Self::task_start`]; this one re-badges it — the pid, or
    /// `pid | PM_DEATH_SUPPRESS` for a respawn's suppressed relay-exit.
    fn watch_ctx(&mut self, proc: u64, ep: u64, badge: u64) -> Result<(), u64>;
    /// The lift: `TASK_CREATE` + `TASK_CTX_*` + `TASK_START` over the
    /// suspended child (the tranche page is arg0 — the birthright
    /// contract's port spelling). `death` is the endpoint and the badge
    /// of its death word, bound BEFORE the first instruction: a child
    /// that ended sooner left a row alive for good, and its launcher's
    /// `waitpid` with it. A refused bind refuses the start.
    fn task_start(
        &mut self,
        proc: u64,
        ip: u64,
        sp: u64,
        arg: u64,
        tls: u64,
        death: Option<(u64, u64)>,
    ) -> Result<(), u64>;
    /// The abort path's teardown: kill the context, revoke the
    /// half-built space.
    fn task_destroy(&mut self, proc: u64) -> Result<(), u64>;
    /// A dead task's release: everything the manager holds for it —
    /// the space, the context, the frames the load drew — goes back
    /// (the death word already stored what a WAIT will answer). The
    /// real seam skips the kill (there is no context to stop).
    fn task_release(&mut self, proc: u64) {
        let _ = self.task_destroy(proc);
    }
    /// The **signal door word** (v3): `IPC_SEND` onto the app's own
    /// service channel — the door the pid names (the manager holds it
    /// whole: it created it, its slot IS the pid). The word is the
    /// delivery shape (`PM_SIGNAL_MARK | sig`); the app's libposix
    /// drains the door at its poll points.
    fn door_send(&mut self, door: u64, word: u64) -> Result<(), u64>;
    /// The asynchronous trigger after a door word (PLAN 5.3):
    /// `TASK_KICK` on the app's main context, so
    /// a compute loop or a blocked wait notices the word now instead of
    /// at its next poll point. Best effort; the default does nothing.
    fn doorbell(&mut self, _proc: u64) {}
    /// The **parked wait's wake** (v3): `SLEEP_WAKE` on the wake handle
    /// a `WAIT|PARK` caller conveyed (a minted sync-object reference —
    /// the right is the mint's own word), badged with the dead pid —
    /// the parked caller's park ends and its re-poll reaps.
    fn wake(&mut self, wake: u64, badge: u64) -> Result<(), u64>;
    /// Drops a conveyed reference the request carried but the answer
    /// did not spend (a reaped-before-registration wake handle, a
    /// dead session's residue) — the cap-table hygiene word.
    fn cap_drop(&mut self, cap: u64) -> Result<(), u64>;
    /// The process view (v7): how long the app behind `proc` (its
    /// address space) has run, in `TIME_FREQ` ticks (`AS_CPU_TIME`).
    /// The default answers 0 (a seam without the kernel's clock).
    fn cpu_time(&mut self, proc: u64) -> u64 {
        let _ = proc;
        0
    }
    /// Clones the launcher's FS session (`fs_cap`) into a per-app FS
    /// session (`FS_OP_CLONE_SESSION`). `Ok(Some((cap, brand)))` gives
    /// the app its own session cap; `Ok(None)` falls back to granting
    /// `fs_cap` directly (used by unit-test seams without FS cloning).
    /// `handles`: the app's handle quota from its manifest (`0` = the
    /// launcher's own; srv-fs never gives more than that). `flags`:
    /// `FS_CLONE_*`.
    fn fs_clone_session(&mut self, fs_cap: u64, handles: u32, flags: u64) -> Result<Option<(u64, u64)>, u64> {
        let _ = (fs_cap, handles, flags);
        Ok(None)
    }
    /// v12: hands the session cloned under `target` (its brand) copies
    /// of `handles` from the session `source` (srv-fs `GIVE`, on the
    /// source's own cap: only the session a clone came from may give
    /// it handles). The default gives nothing (a seam without FS).
    /// Prepare or commit the advisory locks inherited by the new FS
    /// session. Ending a prepared session rolls the move back.
    fn fs_lock_move(&mut self, _source: u64, _target: u64, _commit: bool) -> Result<(), u64> {
        Ok(())
    }

    fn fs_give(&mut self, source: u64, target: u64, handles: &[u64]) -> Result<(), u64> {
        let _ = (source, target, handles);
        Ok(())
    }
    /// v18: the session cloned under `target` sees only these directories
    /// of `source` (srv-fs `SCOPE_READ`/`SCOPE_FULL`, on the source's own
    /// cap). No default that lets them through: a child must never start
    /// with more than its launcher asked for.
    fn fs_scope(&mut self, source: u64, target: u64, dirs: &[(u64, bool)]) -> Result<(), u64> {
        let _ = (source, target, dirs);
        Err(u64::from(nomad::abi::code::CAP_NOT_FOUND))
    }
    /// v13: one holder word to SRV.Net through the manager's door
    /// (`GIVE`/`CLONE`/`KEEP`/`DROP`, netsockabi v6). The default has no
    /// net plane.
    fn net_word(&mut self, door: u64, op: u64, a0: u64, a1: u64) -> Result<(), u64> {
        let _ = (door, op, a0, a1);
        Err(permabi::PM_E_NO_SERVICE)
    }
    /// The rights of the user whose FS session `fs_cap` is (SRV.Auth's
    /// word behind `auth_door`): `Ok(None)` for a session of no user (a
    /// system server's), `Err` when the user's rights cannot be had (no
    /// open session, no SRV.Auth).
    fn user_rights(&mut self, fs_cap: u64, auth_door: u64) -> Result<Option<(u64, u64)>, u64> {
        let _ = (fs_cap, auth_door);
        Ok(None)
    }
    /// Whether SRV.Auth says the login session `id` is over.
    fn session_ended(&mut self, door: u64, id: u64) -> bool {
        let _ = (door, id);
        false
    }
    /// `count` programs were stopped because their session ended.
    fn session_programs_stopped(&mut self, count: usize) {
        let _ = count;
    }

    /// Closes a per-app FS session (`FS_OP_END_SESSION`) and drops its
    /// cap. Called when the app exits, faults, is killed, or its launch
    /// or respawn is torn down.
    fn fs_end_session(&mut self, fs_cap: u64) {
        let _ = fs_cap;
    }
    /// A memory sub-pool of at most `most` pages for one app under
    /// `parent_pool` (`POOL_SPLIT`): a ceiling ([`crate::image::keep`]), or
    /// with `own` pages taken from it at once ([`crate::image::share`]).
    /// `None` falls back to direct delegation.
    fn pool_split(&mut self, parent_pool: u64, most: usize, own: bool) -> Option<u64> {
        let _ = (parent_pool, most, own);
        None
    }
    /// Holds the program in `proc` itself to `most` pages, whatever its pool has.
    fn memory_limit(&mut self, proc: u64, most: usize) {
        let _ = (proc, most);
    }
    /// Reserve the lazy portion of the stack against the child's runtime pool.
    fn reserve_stack(&mut self, proc: u64, pool: u64, stack_top: u64) -> Result<(), u64>;
    /// Revokes and destroys an app's sub-pool, refunding remaining pages
    /// back to the parent pool. Must be called AFTER `task_destroy`/`task_release`.
    fn pool_drop(&mut self, pool: u64) {
        let _ = pool;
    }
    /// The watch plane (v6): mints a **ticket** — a reference to the
    /// manager's private anchor, rights `TRANSFER` only, badged `id` —
    /// riding the reply (moved). Returns the cap word. The default is
    /// the honest gap (a seam without an anchor issues nothing).
    fn ticket_mint(&mut self, _id: u64) -> Result<u64, u64> {
        Err(WATCH_GAP)
    }
    /// The watch plane (v6): is the conveyed `ticket` a reference to
    /// the manager's OWN anchor (`CAP_SAME`)? `Some(id)` = genuine, its
    /// badge; `None` = forged or void. The reference is released either
    /// way (a ticket is spent by the attempt).
    fn ticket_check(&mut self, _ticket: u64) -> Option<u64> {
        None
    }

    /// The signal plane (v8, 2026-12-12): does the conveyed `cap` name
    /// the SAME task as the manager's own lever `proc` (`CAP_SAME`)?
    /// The cross-box signal's authority: whoever holds a reference to
    /// the app's process capability may signal it, brand or no brand.
    /// Identity only — nothing is spent here; the handler releases the
    /// conveyance once, match or no match (the ticket discipline).
    fn proc_same(&mut self, _cap: u64, _proc: u64) -> bool {
        false
    }
    /// The watch plane (v6): the conveyed sink's kernel badge, if it is
    /// a channel reference the manager can write (`CAP_INFO`).
    fn sink_badge(&mut self, _sink: u64) -> Option<u64> {
        None
    }
    /// The watch plane (v6): `IPC_TRY_SEND` of an event word on a sink —
    /// never parks the keeper's loop.
    fn sink_send(&mut self, _sink: u64, _word: u64) -> crate::watch::SinkSend {
        crate::watch::SinkSend::Dead
    }
    /// The suspended load of the image file (the caller's session and
    /// purse armed by the composition root; the nomad loader's
    /// segments-and-stack half): the pipeline computes the digest,
    /// asks the **oracle** (the local gate, or the `PM_OP_AUTHORIZE`
    /// round-trip the real seam drives — fail-closed is the seam's
    /// own law), maps nothing before the verdict. Returns
    /// `(task_id, entry, stack_top, proc_cap)`.
    fn load_suspended(
        &mut self,
        image_handle: u64,
        oracle: &dyn GateOracle,
        ask: &GateRequest,
        libs: &[crate::manifest::LibPin],
        plugin_dirs: &[crate::manifest::PluginDir],
        posix_root: bool,
    ) -> Result<(u64, u64, u64, u64), LoadRefusal>;
}

/// The manager's own authorities (the composition root discovers
/// them once): the self-keeper conveyance (every app's keeper) and
/// the service endpoint (the death watches' landing zone).
#[derive(Clone, Copy, Debug)]
pub struct LaunchAuthority {
    /// The manager's self-keeper conveyance (`SYS_KEEPER_SET`'s
    /// start cap; `0` = not granted — the apps spawn keeperless,
    /// their first fault abandoned: the honest refusal, loudly
    /// logged).
    pub keeper_start: u64,
    /// The manager's door-mint (the source of the apps' manager
    /// sender grants; `0` = none).
    pub service_ep: u64,
    /// The death watches' landing zone: the manager's own doorbell —
    /// the RECEIVE side (`TASK_EXIT_BIND` wants READ on a channel
    /// target; a sender cannot carry the binding). `0` = no watches.
    pub death_ep: u64,
    /// SRV.Auth's door (Init's grant under `PM_AUTH_BRAND`, delegable):
    /// the source of the apps' `auth` grants. `0` = none.
    pub auth_door: u64,
    /// The file server's door for the apps' `media` grants (Init's grant
    /// under `PM_MEDIA_BRAND`, delegable). `0` = none.
    pub media_door: u64,
    /// SRV.Net's door for the apps' `net` grants (Init's grant under
    /// `PM_NET_BRAND`, delegable). `0` = none.
    pub net_door: u64,
    /// SRV.Dev's door for the apps' `devices` grants (Init's grant under
    /// `PM_DEVICES_BRAND`, delegable). `0` = none.
    pub devices_door: u64,
    /// SRV.Pkg's door for the apps' `pkg` grants (Init's grant under
    /// `PM_PKG_BRAND`, delegable). `0` = none.
    pub pkg_door: u64,
    /// srv-audio's service cap (`PM_AUDIO_BRAND`, delegable). `0` = none.
    pub audio_door: u64,
    /// The file server's door for the apps' `install` grants (Init's grant
    /// under `PM_INSTALL_BRAND`, delegable). `0` = none: not an installer's
    /// system.
    pub install_door: u64,
}

/// A successful launch's whole answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Launched {
    /// The registry row (the dispatcher's to add — or to REKEY onto,
    /// the respawn's word).
    pub app: App,
    /// The proc-cap derivation the launcher's reply conveys (caps[0]
    /// — the session's own view of the app).
    pub launcher_proc: u64,
}

impl Launched {
    /// Roll back a launch that the registry could not take ownership of.
    pub fn abort(self, seam: &mut impl LaunchSeam) {
        let _ = seam.cap_drop(self.launcher_proc);
        rollback_launch(seam, self.app.proc_cap, self.app.fs_session, self.app.app_pool, self.app.service);
        if self.app.desk_door != 0 {
            let _ = seam.cap_drop(self.app.desk_door);
        }
    }
}

/// A dead program's channels: its service channel, and a desktop's door.
pub(crate) fn drop_doors(seam: &mut impl LaunchSeam, app: &App) {
    let _ = seam.cap_drop(app.service);
    if app.desk_door != 0 {
        let _ = seam.cap_drop(app.desk_door);
    }
}

pub(crate) fn rollback_launch(seam: &mut impl LaunchSeam, proc: u64, fs_session: u64, pool: u64, service_ep: u64) {
    if fs_session != 0 {
        seam.fs_end_session(fs_session);
    }
    let _ = seam.task_destroy(proc);
    if service_ep != 0 {
        let _ = seam.cap_drop(service_ep);
    }
    if pool != 0 {
        seam.pool_drop(pool);
    }
}

/// The supervisor's canonical sources. A launch can also use delegated
/// sources, whose authority cannot be reconstructed from its service mask.
fn fork_service(auth: &LaunchAuthority, desk_door: u64, name: &str, pid: u64) -> Option<(u64, u64)> {
    use permabi::*;
    let (cap, badge) = match name {
        SERVICE_AUTH => (auth.auth_door, auth_app_brand(pid)),
        SERVICE_MEDIA => (auth.media_door, media_app_brand(pid)),
        SERVICE_NET => (auth.net_door, net_app_brand(pid)),
        SERVICE_DEVICES => (auth.devices_door, devices_app_brand(pid)),
        SERVICE_WAYLAND => (desk_door, wayland_app_brand(pid)),
        SERVICE_AUDIO => (auth.audio_door, audio_app_brand(pid)),
        _ => return None,
    };
    (cap != 0 && cap != VOID_CAP).then_some((cap, badge))
}

const FORK_SERVICES: [&str; 6] = [
    permabi::SERVICE_AUTH, permabi::SERVICE_MEDIA, permabi::SERVICE_NET,
    permabi::SERVICE_DEVICES, permabi::SERVICE_WAYLAND, permabi::SERVICE_AUDIO,
];

pub(crate) fn fork<S: LaunchSeam>(
    seam: &mut S,
    auth: &LaunchAuthority,
    parent: App,
    pid: u64,
    entry: u64,
    frame: u64,
    tls: u64,
    linked: bool,
    grants: &[FdGrant],
    // The sender of the terminal the child shares, or void.
    terminal: u64,
    desk_door: u64,
) -> Result<App, (u64, u64)> {
    let resource = |detail| (permabi::PM_E_RESOURCES, detail);
    let pool = seam.pool_split(parent.app_pool, usize::MAX, false).filter(|pool| *pool != 0).ok_or(resource(0))?;
    let proc = match seam.fork_space(parent.proc_cap, pool, linked) {
        Ok(proc) => proc,
        Err(error) => {
            seam.pool_drop(pool);
            return Err(error);
        }
    };
    let mut fs_session = 0;
    let mut service = 0;
    let mut net_cloned = 0;
    let child = (|| {
        fs_session = seam.fork_fs(parent.fs_session).map_err(resource)?;
        service = seam.endpoint_create(APP_SERVICE_BRAND).map_err(resource)?;
        seam.cap_mint(proc, proc, 0).map_err(resource)?;
        seam.endpoint_grant(proc, service, pid).map_err(resource)?;
        seam.cap_mint(proc, pool, rights::DELEGATE).map_err(resource)?;
        seam.endpoint_grant(proc, fs_session, word_brand(permabi::SERVICE_FS)).map_err(resource)?;
        for name in FORK_SERVICES {
            if parent.fork_grants & permabi::service_right(name).unwrap_or(0) != 0 {
                let (source, badge) = fork_service(auth, desk_door, name, pid).ok_or((permabi::PM_E_NO_SERVICE, 0))?;
                if name == permabi::SERVICE_WAYLAND {
                    seam.desk_sender_grant(proc, source, badge).map_err(resource)?;
                } else {
                    seam.endpoint_grant(proc, source, badge).map_err(resource)?;
                }
                if name == permabi::SERVICE_NET {
                    // v13: the child holds every socket the parent does.
                    seam.net_word(source, netsockabi::NS_OP_CLONE, parent.pid, pid)
                        .map_err(|e| (permabi::PM_E_RESOURCES, e))?;
                    net_cloned = source;
                }
            }
        }
        seam.manager_grant(proc, auth.service_ep, pid).map_err(resource)?;
        for grant in grants {
            seam.fd_cap_grant(proc, grant).map_err(resource)?;
        }
        if terminal != VOID_CAP {
            seam.console_grant(proc, terminal, nomad::tranche::ROLE_TERMINAL)
                .map_err(|detail| (permabi::PM_E_NO_AUTHORITY, detail))?;
        }
        seam.fork_start(proc, entry, frame, tls, auth.death_ep, pid).map_err(resource)?;
        Ok(App {
            brand: parent.pid,
            pid,
            service,
            task_id: proc,
            proc_cap: proc,
            granted_mask: parent.granted_mask,
            fork_grants: parent.fork_grants,
            fork_pending: true,
            auth_session: parent.auth_session,
            name: parent.name,
            fs_session,
            app_pool: pool,
            pgid: parent.pgid,
            sid: parent.sid,
            desktop: parent.desktop,
            ignored: parent.ignored,
            blocked: parent.blocked,
            ..App::default()
        })
    })();
    if child.is_err() {
        if net_cloned != 0 {
            let _ = seam.net_word(net_cloned, netsockabi::NS_OP_DROP, pid, 0);
        }
        rollback_launch(seam, proc, fs_session, pool, service);
    }
    child
}

/// What the launching side lets the child have (B.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The services the child may hold at most: the calling app's own
    /// (`u64::MAX` for a launcher that is not an app). A manifest
    /// asking for more refuses `PM_E_NO_AUTHORITY`.
    pub ceiling: u64,
    /// `PM_OP_NARROW`: the services the child starts without.
    pub withhold: u64,
    /// v11: capabilities the child gets as descriptors (a pipe's frame
    /// and channels; memfd later), each a tranche entry of role
    /// `PIPE_ROLE_FD_CAP`.
    pub fd_grants: [Option<FdGrant>; FD_GRANTS_MAX],
    /// v12: FS handles of the caller's session the child gets under
    /// the same numbers in its own (srv-fs `GIVE`, before it runs).
    pub files: [u64; permabi::PM_FILE_PASSES_MAX],
    pub nfiles: usize,
    /// v13: SRV.Net sockets of the caller the child holds too (`GIVE`,
    /// before it runs).
    pub socks: [u64; permabi::PM_SOCK_PASSES_MAX],
    pub nsocks: usize,
    /// v13: a respawn of a net app — the image keeps `socks` and lets go
    /// of the rest (`KEEP`, just before the lift) instead of `GIVE`.
    pub keep_socks: bool,
    /// A respawn (`execve`): the old session's advisory locks move to the
    /// new one (POSIX keeps them across exec).
    pub move_locks: bool,
    /// A respawn from the caller's own pool: the image goes on with it.
    pub keep_pool: bool,
    /// The caller is a desktop: the child gets pages of its own.
    pub own_pages: bool,
    /// v18: the only directories the child sees, as (handle in the FS
    /// session the launch takes, to read only); none: all it shows.
    pub scopes: [(u64, bool); permabi::PM_SCOPES_MAX],
    pub nscopes: usize,
    /// v17: the door of the desktop the caller runs in, the source of the
    /// child's `wayland`; 0 outside a desktop.
    pub desk_door: u64,
}

/// The most capabilities one launch hands on as descriptors.
pub const FD_GRANTS_MAX: usize = 12;

/// How a descriptor's capability is minted for the child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdCapKind {
    /// A frame: READ|WRITE|MAP.
    Frame,
    /// A channel: READ|WRITE.
    Channel,
}

/// One capability a launch hands on as a descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdGrant {
    /// The manager's own cap.
    pub src: u64,
    pub kind: FdCapKind,
    /// The tranche entry's badge and aux words (a pipe's: the ends,
    /// and `id << 8 | k`).
    pub badge: u64,
    pub aux: u64,
}

impl Limits {
    pub const NONE: Self = Self {
        ceiling: u64::MAX, withhold: 0, fd_grants: [None; FD_GRANTS_MAX],
        files: [0; permabi::PM_FILE_PASSES_MAX], nfiles: 0,
        socks: [0; permabi::PM_SOCK_PASSES_MAX], nsocks: 0, keep_socks: false, move_locks: false,
        keep_pool: false, own_pages: false,
        scopes: [(0, false); permabi::PM_SCOPES_MAX], nscopes: 0,
        desk_door: 0,
    };
}

/// Runs the whole pipeline for one `LAUNCH` request. The `brand` is
/// the delivered CALL's word (the registry's key). `blob` is the
/// caller's pending **birth blob** (empty = the old plain birth, no
/// argv conveyance); `pid` is the pid the row answers — a fresh one
/// from the registry's counter, or the respawn's standing word (the
/// replacement answers the OLD pid: `getpid` survives an `execve`, the
/// death watch keys on it, the registry row never moves); `oracle` is the verdict source — the
/// remote gate (SRV.Perm's door, the `PM_OP_AUTHORIZE` consult) in
/// the real composition, the compiled-in local gate in the
/// perm-less dev world. Every refusal answers `(code, detail)` in
/// the PM table's own words.
pub fn launch<S: LaunchSeam>(
    seam: &mut S,
    auth: &LaunchAuthority,
    req: &Request,
    brand: u64,
    blob: &[u8],
    pid: u64,
    oracle: &dyn GateOracle,
    limits: Limits,
) -> Result<Launched, (u64, u64)> {
    let mut desk_door = 0;
    let launched = launch_with(seam, auth, req, brand, blob, pid, oracle, limits, &mut desk_door);
    if launched.is_err() && desk_door != 0 {
        let _ = seam.cap_drop(desk_door);
    }
    launched
}

/// [`launch`], but a desktop's door made on the way (`desk_door`) is the
/// caller's to drop when it fails.
#[allow(clippy::too_many_arguments)]
fn launch_with<S: LaunchSeam>(
    seam: &mut S,
    auth: &LaunchAuthority,
    req: &Request,
    brand: u64,
    blob: &[u8],
    pid: u64,
    oracle: &dyn GateOracle,
    limits: Limits,
    desk_door: &mut u64,
) -> Result<Launched, (u64, u64)> {
    let desktop = req.opcode == permabi::PM_OP_LAUNCH_DESKTOP;
    // The request's shape: the FS cap and the purse must live (the
    // reads and the load both need them; a void slot is the request
    // that never armed the server).
    if req.caps[0] == VOID_CAP || req.caps[1] == VOID_CAP {
        return Err((permabi::PM_E_NO_AUTHORITY, 0));
    }
    // The per-request conveyance: the reads' authority and the purse —
    // the real seam's every draw bills these, never the manager's own.
    seam.armed(req.caps[0], req.caps[1]);

    // 1. The sidecar: one page, read with the caller's own FS
    //    authority (the conveyed cap — the reads never widen the
    //    manager's).
    let mut page = [0u8; permabi::SIDECAR_MAX];
    //    The image's own manifest fork first; a caller that conveyed a
    //    separate sidecar handle (the legacy `<image>.mf`) is read when
    //    the image carries none.
    let len = match seam.read_fork(req.arg, permabi::MANIFEST_FORK, &mut page) {
        Ok(len) => len.min(page.len()),
        Err(_) if req.arg2 != req.arg => match seam.read_file(req.arg2, &mut page) {
            Ok(len) => len.min(page.len()),
            Err(detail) => return Err((permabi::PM_E_BAD_HANDLE, detail)),
        },
        Err(detail) => return Err((permabi::PM_E_BAD_HANDLE, detail)),
    };
    let (text, sig) = match split(&page[..len]) {
        Ok(pair) => pair,
        Err(_) => return Err((permabi::PM_E_BAD_MANIFEST, 0)),
    };
    let manifest = match parse(text) {
        Ok(manifest) => manifest,
        Err(_) => return Err((permabi::PM_E_BAD_MANIFEST, 1)),
    };

    // 2. The gate's ask: the manifest digest and the tail (the
    //    verdict itself rides the load pipeline's own oracle seam —
    //    the digest of the very bytes the load would map joins the
    //    ask INSIDE the load, and the verdict lands before the first
    //    map; the ask's bytes pack into the permgate record).
    use sha2::{Digest, Sha256};
    let manifest_digest: [u8; 32] = Sha256::digest(text).into();
    let mut sig_tail = [0u8; 64];
    sig_tail.copy_from_slice(sig);
    let ask = GateRequest { manifest_digest, sig: sig_tail };

    // 3. The grant plan: the manifest ∩ the conveyed caps (a
    //    declared-but-void slot refuses — the session cannot grant
    //    what it does not hold), less what the parent withholds.
    let doors = crate::policy::Doors {
        auth: auth.auth_door,
        media: auth.media_door,
        net: auth.net_door,
        devices: auth.devices_door,
        wayland: limits.desk_door,
        pkg: auth.pkg_door,
        audio: auth.audio_door,
        install: auth.install_door,
    };
    let mut plan = match GrantPlan::plan(&manifest, req, doors, limits.withhold) {
        Ok(plan) => plan,
        Err(crate::policy::PlanError::NoService(word)) => {
            // The detail word names which service (the dictionary's
            // bit — the reply's own vocabulary).
            return Err((permabi::PM_E_NO_SERVICE, permabi::service_right(word).unwrap_or(0)));
        }
    };

    // 3. (cont.) What is left may not exceed what the parent holds itself.
    let beyond = plan.mask & !limits.ceiling;
    if beyond != 0 {
        return Err((permabi::PM_E_NO_AUTHORITY, beyond));
    }

    // 3a. The user's ceiling: a launch over a logged-on user's FS
    //     session grants no service the account does not hold. The
    //     missing bits ride the detail word; a user whose rights cannot
    //     be had holds none.
    let mut admin = false;
    let auth_session = match seam.user_rights(req.caps[0], auth.auth_door) {
        Ok(None) => 0,
        Ok(Some((rights, id))) => {
            let missing = plan.mask & !rights;
            if missing != 0 {
                return Err((permabi::PM_E_NO_AUTHORITY, missing));
            }
            admin = rights & authabi::users::USERS_RIGHT_USERS != 0;
            plan.grant_by_account(&manifest, doors, limits.withhold, limits.ceiling, rights);
            id
        }
        Err(_) => return Err((permabi::PM_E_NO_AUTHORITY, plan.mask)),
    };

    // 4. The suspended load — the oracle rides inside (the pipeline
    //    computes the digest of the very bytes it would map and asks
    //    the gate BEFORE the first map; a gate refusal destroys the
    //    never-started, mapless task).
    let (task_id, entry, stack_top, app_proc) =
        match seam.load_suspended(req.arg, oracle, &ask, &manifest.libs, &manifest.plugin_dirs, manifest.posix_root) {
        Ok(quadruple) => quadruple,
        Err(LoadRefusal::Gate) => return Err((permabi::PM_E_SIGNATURE, 0)),
        Err(LoadRefusal::Other(detail)) => {
            // Resources, format, bounds — the pipeline already
            // destroyed the half-built task; the raw word rides the
            // reply's detail slot.
            return Err((permabi::PM_E_RESOURCES, detail));
        }
    };

    // 5. The endowment grants (the entry contract's consecutive
    //    slots). From here, every failure destroys the task and closes
    //    any cloned FS session, pool, and owned service channel.
    let mut app_fs_session: u64 = 0;
    let most = crate::image::most_pages(manifest.memory, desktop);
    // What a failure gives back; a respawn's pool is still the old image's.
    let app_pool = if limits.keep_pool {
        seam.memory_limit(app_proc, most);
        0
    } else {
        seam.pool_split(req.caps[1], most, limits.own_pages).unwrap_or(0)
    };
    let pool_src = if app_pool != 0 { app_pool } else { req.caps[1] };
    if let Err(e) = seam.reserve_stack(app_proc, pool_src, stack_top) {
        rollback_launch(seam, app_proc, app_fs_session, app_pool, 0);
        return Err((permabi::PM_E_RESOURCES, e));
    }
    let service_ep = match seam.endpoint_create(APP_SERVICE_BRAND) {
        Ok(cap) => cap,
        Err(e) => {
            rollback_launch(seam, app_proc, app_fs_session, app_pool, 0);
            return Err((permabi::PM_E_RESOURCES, e));
        }
    };
    // The pid is the caller's word (the registry's counter, or the
    // respawn's standing pid). One number, three homes: the reply,
    // the doorbell badge, the death word's badge.
    let child_self = match seam.cap_mint(app_proc, app_proc, 0) {
        Ok(cap) => cap,
        Err(e) => {
            rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
            return Err((permabi::PM_E_RESOURCES, e));
        }
    };
    if let Err(e) = seam.endpoint_grant(app_proc, service_ep, pid) {
        rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
        return Err((permabi::PM_E_RESOURCES, e));
    }
    if let Err(e) = seam.cap_mint(app_proc, pool_src, rights::DELEGATE) {
        rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
        return Err((permabi::PM_E_RESOURCES, e));
    }
    let mut fork_grants = 0;
    // FS v12: the (old session, new brand) pair an execve's locks move
    // between, done at the point of no return below.
    let mut lock_move: Option<(u64, u64)> = None;
    for (word, conveyed) in plan.grants[..plan.len].iter() {
        let word = word.unwrap_or("");
        if word == permabi::SERVICE_WAYLAND {
            // Each app its own badge: the desktop learns which process
            // connects. The desktop itself declares the service for its
            // apps' sake and takes no sender of its own door.
            if !desktop {
                let brand = permabi::wayland_app_brand(pid);
                if let Err(e) = seam.desk_sender_grant(app_proc, *conveyed, brand) {
                    rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
                    return Err((permabi::PM_E_RESOURCES, e));
                }
                fork_grants |= permabi::RIGHT_WAYLAND;
            }
            continue;
        }
        // `fs`: each app gets its own cloned FS session (`FS_OP_CLONE_SESSION`)
        // instead of sharing the launcher's session; closed on death/respawn.
        let (grant_cap, brand) = if word == permabi::SERVICE_FS {
            match seam.fs_clone_session(*conveyed, manifest.fs_handles, manifest.fs_flags()) {
                Ok(Some((cloned_cap, cloned_brand))) => {
                    app_fs_session = cloned_cap;
                    // v12: the files the parent's descriptors name.
                    let files = &limits.files[..limits.nfiles];
                    if !files.is_empty() {
                        if let Err(e) = seam.fs_give(*conveyed, cloned_brand, files) {
                            rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
                            return Err((permabi::PM_E_NO_AUTHORITY, e));
                        }
                    }
                    let scopes = &limits.scopes[..limits.nscopes];
                    if !scopes.is_empty()
                        && let Err(e) = seam.fs_scope(*conveyed, cloned_brand, scopes)
                    {
                        rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
                        return Err((permabi::PM_E_NO_AUTHORITY, e));
                    }
                    if limits.move_locks {
                        lock_move = Some((*conveyed, cloned_brand));
                    }
                    (cloned_cap, word_brand(word))
                }
                Ok(None) if !manifest.posix_root && limits.nscopes == 0 => (*conveyed, word_brand(word)),
                Ok(None) => {
                    rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
                    return Err((permabi::PM_E_RESOURCES, 0));
                }
                Err(e) => {
                    rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
                    return Err((permabi::PM_E_RESOURCES, e));
                }
            }
        } else if word == permabi::SERVICE_AUTH {
            // `auth`: each app its own brand (SRV.Auth's sessions and rate
            // limits are per brand).
            (*conveyed, permabi::auth_app_brand(pid))
        } else if word == permabi::SERVICE_MEDIA {
            // `media`: each app its own badge (the file server keys the
            // restricted media plane on the `fm` tag).
            (*conveyed, permabi::media_app_brand(pid))
        } else if word == permabi::SERVICE_DEVICES {
            // `devices`: each app its own viewer badge (SRV.Dev answers
            // the `dv` tag the read-only catalog words alone).
            (*conveyed, permabi::devices_app_brand(pid))
        } else if word == permabi::SERVICE_PKG {
            // `pkg`: SRV.Pkg reads in the tag who may change the programs.
            // Only somebody can be an administrator, a session of no user is
            // none. A fork does not get the service (`fork_service`).
            (*conveyed, permabi::pkg_app_brand(pid, admin))
        } else if word == permabi::SERVICE_INSTALL {
            // `install`: the file server knows an installer by the tag, and
            // its disk by the whole badge. Not a fork's either.
            (*conveyed, permabi::install_app_brand(pid))
        } else if word == permabi::SERVICE_NETCONF {
            (*conveyed, permabi::net_config_brand(pid))
        } else if word == permabi::SERVICE_ACCOUNTS {
            (*conveyed, permabi::accounts_app_brand(pid))
        } else if word == permabi::SERVICE_AUDIO {
            (*conveyed, permabi::audio_app_brand(pid))
        } else if word == permabi::SERVICE_NET && *conveyed == auth.net_door {
            // `net` off the manager's door: each app its own badge (SRV.Net
            // keys the sockets by it). v13: the caller's sockets the child
            // holds too.
            for &h in limits.socks[..limits.nsocks].iter().filter(|_| !limits.keep_socks) {
                if let Err(e) = seam.net_word(auth.net_door, netsockabi::NS_OP_GIVE, h, brand | pid << 32) {
                    rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
                    return Err((permabi::PM_E_NO_AUTHORITY, e));
                }
            }
            (*conveyed, permabi::net_app_brand(pid))
        } else {
            (*conveyed, word_brand(word))
        };
        match seam.endpoint_grant(app_proc, grant_cap, brand) {
            Ok(_) => {}
            // The service's server ended for good and srv-init took its
            // door back (a console without a NIC: srv-net exits): the
            // service is absent, as if the manager never had it.
            Err(e) if e == u64::from(nomad::abi::code::CAP_NOT_FOUND) && word != permabi::SERVICE_FS => continue,
            Err(e) => {
                rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
                return Err((permabi::PM_E_RESOURCES, e));
            }
        }
        if (word == permabi::SERVICE_FS && app_fs_session != 0)
            || fork_service(auth, limits.desk_door, word, pid) == Some((grant_cap, brand))
        {
            fork_grants |= permabi::service_right(word).unwrap_or(0);
        }
    }
    if permabi::console_launch(req.opcode) {
        let role = if req.opcode == permabi::PM_OP_LAUNCH_PAD {
            nomad::tranche::ROLE_PAD
        } else {
            nomad::tranche::ROLE_TERMINAL
        };
        if let Err(detail) = seam.console_grant(app_proc, req.caps[2], role) {
            rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
            return Err((permabi::PM_E_NO_AUTHORITY, detail));
        }
    }
    if desktop {
        for conveyed in [req.caps[2], req.caps[3]] {
            if let Err(detail) = seam.desk_service_grant(app_proc, conveyed) {
                rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
                return Err((permabi::PM_E_NO_AUTHORITY, detail));
            }
        }
        let made = seam.endpoint_create(permabi::PM_WAYLAND_BRAND).and_then(|door| {
            *desk_door = door;
            seam.endpoint_grant(app_proc, door, permabi::PM_WAYLAND_BRAND)
        });
        if let Err(e) = made {
            rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
            return Err((permabi::PM_E_RESOURCES, e));
        }
    }
    for grant in limits.fd_grants.iter().flatten() {
        if let Err(detail) = seam.fd_cap_grant(app_proc, grant) {
            rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
            return Err((permabi::PM_E_RESOURCES, detail));
        }
    }
    // The process birthright (W1's other half): the manager's own
    // service doorbell, badged with the pid — the app's right to ASK
    // (its PM-session badge IS its pid: the authority over its own
    // row, the respawn's own word). Not manifest-gated: the asking is
    // infrastructure, like the app's own service channel; the purse
    // and the registry gate the actual launches.
    if auth.service_ep != 0 {
        if let Err(e) = seam.manager_grant(app_proc, auth.service_ep, pid) {
            rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
            return Err((permabi::PM_E_RESOURCES, e));
        }
    }
    // W2's bake: the birth blob — argv\0\0envp\0\0fd-map bytes,
    // opaque to the manager, one frame, the loader's ARGV_VA.
    if !blob.is_empty() {
        if let Err(e) = seam.argv_bake(app_proc, blob) {
            rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
            return Err((permabi::PM_E_RESOURCES, e));
        }
    }
    let arg = child_self;

    // 6. The keeper designation — before the lift, so a task that
    //    faults on its first instruction is kept (the boot spawn
    //    path's own rule). `0` = not granted: the app runs keeperless
    //    (the honest refusal, loudly logged by the composition).
    if auth.keeper_start != 0 {
        if let Err(e) = seam.keeper_set(app_proc, auth.keeper_start) {
            rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
            return Err((permabi::PM_E_RESOURCES, e));
        }
    }

    // Prepare the launcher's cap before letting the replacement run.
    let launcher_proc = match seam.cap_mint(0, app_proc, 0) {
        Ok(cap) => cap,
        Err(e) => {
            rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
            return Err((permabi::PM_E_RESOURCES, e));
        }
    };

    if let Some((source, target)) = lock_move
        && let Err(e) = seam.fs_lock_move(source, target, false)
    {
        let _ = seam.cap_drop(launcher_proc);
        rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
        return Err((permabi::PM_E_RESOURCES, e));
    }

    // v13: an execve'd net app keeps the sockets it passed — before the
    // new image runs, so nothing it opens is taken. (A lift that fails
    // after this leaves the old image without its close-on-exec
    // sockets.)
    if limits.keep_socks {
        for &h in &limits.socks[..limits.nsocks] {
            let _ = seam.net_word(auth.net_door, netsockabi::NS_OP_KEEP, pid, h);
        }
        let _ = seam.net_word(auth.net_door, netsockabi::NS_OP_KEEP, pid, 0);
    }
    // The death watch is bound before the first instruction.
    let death = (auth.death_ep != 0).then_some((auth.death_ep, pid));
    if let Err(e) = seam.task_start(app_proc, entry, stack_top, arg, 0, death) {
        let _ = seam.cap_drop(launcher_proc);
        rollback_launch(seam, app_proc, app_fs_session, app_pool, service_ep);
        return Err((permabi::PM_E_RESOURCES, e));
    }

    if let Some((source, target)) = lock_move
        && seam.fs_lock_move(source, target, true).is_err()
    {
        nomad::log::log(b"exec: FS lock transfer commit refused");
    }

    Ok(Launched {
        app: App {
            brand,
            pid,
            service: service_ep,
            task_id,
            proc_cap: app_proc,
            auth_session,
            granted_mask: plan.mask,
            fork_grants,
            exit: None,
            name: crate::registry::app_name(blob),
            fs_session: app_fs_session,
            app_pool: if limits.keep_pool { req.caps[1] } else { app_pool },
            desk_door: *desk_door,
            desktop: if desktop { pid } else { 0 },
            ..Default::default()
        },
        launcher_proc,
    })
}

/// The brand a conveyed service's grant carries: the service's own
/// word (the dictionary's identity — the downstream server's
/// per-brand table keys on it; the app and its session share the
/// row, which is the UPM inheritance shape).
pub(crate) fn word_brand(word: &str) -> u64 {
    match word {
        permabi::SERVICE_FS => u32::from_le_bytes(*b"fses") as u64,
        permabi::SERVICE_NET => u32::from_le_bytes(*b"nete") as u64,
        permabi::SERVICE_TIMER => u32::from_le_bytes(*b"tmep") as u64,
        _ => 0,
    }
}
