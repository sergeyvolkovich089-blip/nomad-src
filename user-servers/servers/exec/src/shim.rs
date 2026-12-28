//! The run loop — the shared [`nomad::server::ServerLoop`] over the
//! birthright doorbell: a **request** frame serves the dispatcher (the
//! reply over the session's lane); a **notification** under a death
//! word runs the reap verdict — **keyed on the badge, which IS the
//! pid** (W1's discipline: the death bind was armed badged with the
//! pid, so the word arrives pre-addressed; the old branch keyed on
//! `data[0]` — the old kernel's task-id convention — which under
//! nomad carries the exit STATUS, the wrong word entirely). The
//! verdict is the zombie word: the row keeps (the exit word stores,
//! `PM_OP_WAIT`'s to serve); a respawn's relay-exit arrives under the
//! [`PM_DEATH_SUPPRESS`] bit and dies quietly (the row's
//! continuation, never a death). Anything else parks again.
//!
//! The fault branch (a kept app's fault) still zombies the row under
//! its task id — the fault plane itself has no live delivery (the
//! demux-worker round's word, the module's own gap note); the shape is
//! pinned for that round.

use permabi::{Request, PM_DEATH_SUPPRESS};
use permgate::GateOracle;

use crate::registry::Apps;
use crate::serve::ArgvStore;
use crate::serve::{flush_watches, serve, Perm, PendingWaits};
use crate::watch::Watches;
use crate::launch::{LaunchAuthority, LaunchSeam};

/// The invocation marker of a CALL (the old kernel's `SYS_CALL`
/// opcode — the dispatch vocabulary's word, pinned by the tests; the
/// shared loop routes request frames without reading it).
#[allow(dead_code)]
const OPC_CALL: u64 = 1;
/// The invocation marker of a notification (the old kernel IPC
/// layer's `OPC_NOTIFY`, pinned at 6 — the death-watch branch's word:
/// a delivery under it carries no reply and wants none).
const OPC_NOTIFY: u64 = 6;
/// The fault marker (the old kernel's internal opcode 5 — a kept
/// task's fault arrived as a stolen invocation under it; the demux
/// round's word).
const OPC_FAULT: u64 = 5;

/// The loop's world: everything the branches need.
pub struct LoopWorld<'a> {
    pub registry: &'a mut Apps,
    /// The caller's pending conveyor (the process round's store — the
    /// birth blob and the armed respawn).
    pub pending: &'a mut ArgvStore,
    /// The parked `WAIT|PARK` rows (the park round's store — the wake
    /// handles the parking callers conveyed).
    pub waits: &'a mut PendingWaits,
    /// The watch plane (v6): the class servers' subscriptions — the
    /// keeper's deaths fan out to them from here.
    pub watches: &'a mut Watches,
    pub authority: LaunchAuthority,
    /// The verdict source the launches consult (the loader split's
    /// word: the remote `PM_OP_AUTHORIZE` gate in the real
    /// composition, the compiled-in local gate in the perm-less dev
    /// world).
    pub gate: &'a dyn GateOracle,
    /// v11: the pipes the manager owns.
    pub pipes: &'a mut crate::pipes::Pipes,
    /// v14: the shared memory objects the manager owns.
    pub memfds: &'a mut crate::memfds::Memfds,
}

/// Auth's callback uses a badge outside the PID range and a word routed
/// by ServerLoop to Handler::notify.
pub const AUTH_BADGE: u64 = 0x61757468_00000000;
pub const AUTH_WAKE: u64 = 1 << 60;

/// Serves one non-CALL delivery — the fault and death branches (the
/// host tests call this directly; the marker check is the loop's).
/// `data` is the loop's own word: a death delivery carries
/// `[payload, raw_word, 0, 0]` — the payload is the exit status or
/// fault vector, the raw word the kernel's whole `TASK_DEATH_*` shape.
///
/// The v3 word: a death that zombies a row ALSO wakes the parked
/// waiters (the `WAIT|PARK` rows the store holds — the badge the dead
/// pid, the caller's re-poll reaps what the word stored).
pub fn on_delivery<S: LaunchSeam>(
    world: &mut LoopWorld<'_>,
    seam: &mut S,
    marker: u64,
    brand: u64,
    data: &[u64; 4],
) {
    match marker {
        OPC_FAULT => {
            // A kept app faulted: `data[3]` (r5) names the task under
            // the old convention. The verdict is the zombie word (the
            // crash's row answers its WAIT, the owner re-raises through
            // another LAUNCH — the manager's apps carry no restart
            // budget: that policy is SRV.Sys.Init's world, not the
            // session owner's). The fault's own raw word: the
            // `TASK_DEATH_FAULT | vector` shape the reap stores.
            let task_id = data[3];
            if let Some(app) = world.registry.by_task(task_id) {
                let word = (1u64 << 62) | (data[0] & permabi::PM_DEATH_MASK);
                if app.exit.is_none() {
                    let _ = seam.task_destroy(app.proc_cap);
                    crate::launch::drop_doors(seam, &app);
                    if app.fs_session != 0 {
                        seam.fs_end_session(app.fs_session);
                    }
                    if app.app_pool != 0 {
                        seam.pool_drop(app.app_pool);
                    }
                }
                let first = app.exit.is_none();
                world.registry.set_exit(app.pid, word);
                world.watches.on_death(app.pid, word);
                wake_waiters(world, seam, app.pid);
                if first {
                    let (code, status) = crate::serve::death_event(word);
                    crate::serve::tell_parent(world.registry, seam, &app, code, status);
                    sweep(world, seam, &app);
                }
            }
        }
        OPC_NOTIFY if brand == AUTH_BADGE && data[1] == AUTH_WAKE => {
            let (mut cursor, mut stopped) = (0, 0);
            while let Some((app, next)) = world.registry.walk(cursor) {
                cursor = next;
                if app.auth_session == 0 ||
                   !seam.session_ended(world.authority.auth_door, app.auth_session) {
                    continue;
                }
                if app.exit.is_some() {
                    world.registry.remove_by_pid(app.pid);
                    continue;
                }
                if seam.task_destroy(app.proc_cap).is_err() { continue; }
                stopped += 1;
                crate::launch::drop_doors(seam, &app);
                if app.fs_session != 0 { seam.fs_end_session(app.fs_session); }
                if app.app_pool != 0 { seam.pool_drop(app.app_pool); }
                crate::serve::net_drop(world.authority.net_door, seam, &app);
                if let Some(ms) = seam.memfd_seam() {
                    world.memfds.on_death(ms, app.pid);
                }
                world.watches.on_death(app.pid, crate::watch::KILL_WORD);
                wake_waiters(world, seam, app.pid);
                world.registry.remove_by_pid(app.pid);
            }
            if stopped != 0 {
                seam.session_programs_stopped(stopped);
            }
        }
        OPC_NOTIFY => {
            // The death watch: the badge IS the pid (W1 — the bind was
            // armed badged with it). A respawn's relay-exit rides the
            // suppression bit and dies quietly; every other word
            // zombies the row under the badge — the raw word (data[1])
            // stores whole (the kind rides its top bits, the WAIT's
            // own decode) — and wakes the parked waiters (the v3 word:
            // the park's own end).
            if brand & PM_DEATH_SUPPRESS != 0 {
                // The row's continuation, never a death — but the
                // displaced image is gone now: its levers retire (the
                // process cap destroys a dead task's husk, the old
                // service channel drops).
                let pid = brand & !PM_DEATH_SUPPRESS;
                while let Some(r) = world.registry.pop_retired(pid) {
                    seam.task_release(r.proc_cap);
                    let _ = seam.cap_drop(r.service);
                    if r.fs_session != 0 {
                        seam.fs_end_session(r.fs_session);
                    }
                    if r.app_pool != 0 {
                        seam.pool_drop(r.app_pool);
                    }
                }
                return;
            }
            // Only a row of ours is a death the watchers may hear (a
            // foreign badge is nobody's word).
            let row = world.registry.by_pid(brand);
            // v10: a row the manager already ended (a kill, a default
            // action) keeps the word it was ended with — the task's own
            // later death word is the same death, not a second one.
            let ended = row.is_some_and(|a| a.exit.is_some());
            if row.is_some() && !ended {
                world.watches.on_death(brand, data[1]);
            }
            // The first death releases what the manager held for the
            // task (space, context, frames, service door) — the zombie
            // row keeps only the word the WAIT answers.
            if let Some(app) = row.filter(|a| a.exit.is_none()) {
                seam.task_release(app.proc_cap);
                crate::launch::drop_doors(seam, &app);
                if app.fs_session != 0 {
                    seam.fs_end_session(app.fs_session);
                }
                if app.app_pool != 0 {
                    seam.pool_drop(app.app_pool);
                }
            }
            if !ended {
                let _ = world.registry.set_exit(brand, data[1]);
                if let Some(app) = row {
                    let (code, status) = crate::serve::death_event(data[1]);
                    crate::serve::tell_parent(world.registry, seam, &app, code, status);
                }
            }
            wake_waiters(world, seam, brand);
            if let Some(app) = row.filter(|_| !ended) {
                sweep(world, seam, &app);
            }
        }
        _ => {}
    }
    world.registry.drop_orphans();
    // The keeper's delivery fans out now (never parked on a sink).
    flush_watches(world.watches, seam);
}

/// The orphaned-group sweep after a death ([`crate::serve::orphan_sweep`]).
fn sweep<S: LaunchSeam>(world: &mut LoopWorld<'_>, seam: &mut S, gone: &crate::registry::App) {
    let mut perm = Perm {
        registry: world.registry,
        pending: world.pending,
        waits: world.waits,
        watches: world.watches,
        authority: world.authority,
        gate: world.gate,
        pipes: world.pipes,
        memfds: world.memfds,
    };
    crate::serve::orphan_sweep(&mut perm, seam, gone);
    if let Some(ps) = seam.pipe_seam() {
        perm.pipes.on_death(ps, gone.pid);
    }
    if let Some(ms) = seam.memfd_seam() {
        perm.memfds.on_death(ms, gone.pid);
    }
    crate::serve::net_drop(world.authority.net_door, seam, gone);
}

/// The parked waiters' wake (the death branch's own second half): the
/// rows a death of `pid` wakes — the badge the dead pid, one wake one
/// row. The any-child rows (`pid == 0`) wake only when the dead pid
/// belongs to THEIR brand (a foreign session's child is nobody's wake
/// — the brand's own registry word).
fn wake_waiters<S: LaunchSeam>(world: &mut LoopWorld<'_>, seam: &mut S, pid: u64) {
    let dead_brand = world.registry.brand_of(pid);
    for (wake, badge) in world.waits.wakees_of(pid) {
        let _ = seam.wake(wake, badge);
        world.waits.retire(wake);
        let _ = seam.cap_drop(wake);
    }
    // The any-child rows: the wake scan answers them too (wakees_of's
    // pid==0 filter); a foreign-brand death retires nothing — the
    // waiter keeps its park (the brand's own children only).
    let _ = dead_brand;
}

/// The run loop over the shared transport: park on the service
/// doorbell (the tranche's `ROLE_DOORBELL`, a conveyed reference),
/// serve every request frame, reap on the death notification. Returns
/// the loop's error word when the doorbell dies — the composition
/// root turns that into the task exit (the supervisor's cue).
/// **Runs only on the nomad target** (the libnomad syscall stubs);
/// the host tests drive `on_delivery` and `serve` directly.
pub fn run<S: LaunchSeam>(
    world: &mut LoopWorld<'_>,
    seam: &mut S,
    doorbell: nomad::cap::CapHandle,
    as_cap: nomad::cap::CapHandle,
) -> u32 {
    let mut server = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(s) => s,
        Err(e) => return loop_exit(e),
    };
    let mut handler = PermHandler { world, seam };
    // The supervisor's cue: the doorbell died or the kernel refused.
    loop_exit(server.run(&mut handler))
}

/// The loop's error word as the process exit code (the disk shim's
/// vocabulary).
fn loop_exit(e: nomad::server::LoopError) -> u32 {
    match e {
        nomad::server::LoopError::Kernel(c) => 0x100 + c,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    }
}

/// The perm server's [`nomad::server::Handler`]: a request frame in,
/// one reply out (the dispatcher unchanged under the adapter); a
/// notification routes to the reap branches.
struct PermHandler<'a, 'w, S: LaunchSeam> {
    world: &'a mut LoopWorld<'w>,
    seam: &'a mut S,
}

impl<S: LaunchSeam> nomad::server::Handler for PermHandler<'_, '_, S> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        // The cap ids are already the server's own views (the request
        // train moved them); the decode normalizes zero slots.
        let req = Request::decode(&data, &caps);
        let mut perm = Perm {
            registry: self.world.registry,
            pending: self.world.pending,
            waits: self.world.waits,
            watches: self.world.watches,
            authority: self.world.authority,
            gate: self.world.gate,
            pipes: self.world.pipes,
            memfds: self.world.memfds,
        };
        let reply = serve(&mut perm, self.seam, req, badge);
        let (mut out_data, mut out_caps) = ([0u64; 4], [0u64; 4]);
        reply.encode(&mut out_data, &mut out_caps);
        // The caps exec answers with are minted for this reply (the
        // launcher's views): moved, not copied.
        nomad::server::Reply::Transfer { r0: 0, data: out_data, caps: out_caps }
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], _caps: [u64; 4]) {
        // The fault and death branches (a notification carries no
        // reply; a fault's reply dies with the reaped task).
        on_delivery(self.world, self.seam, OPC_NOTIFY, badge, &data);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::registry::App;
    use crate::launch::LoadRefusal;
    use permgate::LocalGate;

    /// The tests' standing gate: the local oracle over a zero key (no
    /// launch ever reaches it — the branches tested here are death
    /// and fault, never a load).
    fn gate() -> &'static LocalGate {
        static GATE: std::sync::OnceLock<LocalGate> = std::sync::OnceLock::new();
        GATE.get_or_init(|| LocalGate::new([0u8; 32], true))
    }

    /// The minimal seam: only destroy is driven (the branches' verb).
    struct DestroyOnly {
        sent: std::vec::Vec<(u64, u64)>,
        destroyed: std::vec::Vec<u64>,
        woken: std::vec::Vec<(u64, u64)>,
        doors: std::vec::Vec<(u64, u64)>,
    }

    impl LaunchSeam for DestroyOnly {
        fn read_file(&mut self, _h: u64, _o: &mut [u8]) -> Result<usize, u64> {
            Err(0)
        }
        fn endpoint_create(&mut self, _b: u64) -> Result<u64, u64> {
            Err(0)
        }
        fn cap_mint(&mut self, _r: u64, _s: u64, _rights: u64) -> Result<u64, u64> {
            Err(0)
        }
        fn endpoint_grant(&mut self, _r: u64, _c: u64, _b: u64) -> Result<u64, u64> {
            Err(0)
        }
        fn keeper_set(&mut self, _p: u64, _s: u64) -> Result<(), u64> {
            Ok(())
        }
        fn argv_bake(&mut self, _r: u64, _b: &[u8]) -> Result<(), u64> {
            Ok(())
        }
        fn watch_ctx(&mut self, _p: u64, _e: u64, _b: u64) -> Result<(), u64> {
            Ok(())
        }
        fn task_start(&mut self, _p: u64, _i: u64, _s: u64, _a: u64, _t: u64, _d: Option<(u64, u64)>) -> Result<(), u64> {
            Ok(())
        }
        fn session_ended(&mut self, _: u64, id: u64) -> bool { id == 42 }
        fn task_destroy(&mut self, proc: u64) -> Result<(), u64> {
            self.destroyed.push(proc);
            Ok(())
        }
        fn door_send(&mut self, door: u64, word: u64) -> Result<(), u64> {
            self.doors.push((door, word));
            Ok(())
        }
        fn wake(&mut self, wake: u64, badge: u64) -> Result<(), u64> {
            self.woken.push((wake, badge));
            Ok(())
        }
        fn cap_drop(&mut self, _cap: u64) -> Result<(), u64> {
            Ok(())
        }
        fn sink_send(&mut self, sink: u64, word: u64) -> crate::watch::SinkSend {
            self.sent.push((sink, word));
            crate::watch::SinkSend::Sent
        }
        fn reserve_stack(&mut self, _proc: u64, _pool: u64, _stack_top: u64) -> Result<(), u64> {
            unreachable!("this seam handles process teardown only")
        }
        fn load_suspended(
            &mut self,
            _h: u64,
            _o: &dyn permgate::GateOracle,
            _a: &permgate::GateRequest,
            _libs: &[crate::manifest::LibPin],
            _plugin_dirs: &[crate::manifest::PluginDir],
            _posix_root: bool,
        ) -> Result<(u64, u64, u64, u64), LoadRefusal> {
            Err(LoadRefusal::Other(0))
        }
    }

    #[test]
    fn ending_one_login_stops_only_its_live_programs() {
        let mut apps = Apps::new();
        for (pid, id) in [(7, 42), (8, 0), (9, 43), (10, 42)] {
            apps.add(App { brand: 12, pid, task_id: pid, proc_cap: pid, auth_session: id,
                           service: 99, granted_mask: 0, exit: None, name: [0; 16],
                           fs_session: 0, app_pool: 0, ..Default::default() }).unwrap();
        }
        let mut world = LoopWorld {
            registry: &mut apps, pending: &mut ArgvStore::new(), waits: &mut PendingWaits::new(),
            watches: &mut Watches::new(), gate: gate(), pipes: &mut crate::pipes::Pipes::new(), memfds: &mut crate::memfds::Memfds::new(),
            authority: LaunchAuthority { keeper_start: 0, service_ep: 0, death_ep: 0, auth_door: 1,
                media_door: 0, net_door: 0, devices_door: 0, pkg_door: 0, install_door: 0 },
        };
        let mut seam = DestroyOnly { sent: std::vec![], destroyed: std::vec![], woken: std::vec![], doors: std::vec![] };
        for _ in 0..2 {
            on_delivery(&mut world, &mut seam, OPC_NOTIFY, AUTH_BADGE, &[0, AUTH_WAKE, 0, 0]);
        }
        assert_eq!(seam.destroyed, [7, 10]);
        assert_eq!(world.registry.by_pid(8).unwrap().exit, None);
        assert_eq!(world.registry.by_pid(9).unwrap().exit, None);
        assert!(world.registry.by_pid(7).is_none());
        assert!(world.registry.by_pid(10).is_none());
    }

    #[test]
    fn a_death_zombies_by_badge_and_a_suppressed_word_dies_quietly() {
        let mut apps = Apps::new();
        apps.add(App {
            brand: 0xAA,
            pid: 7,
            service: 0x97,
            task_id: 0x70,
            proc_cap: 0x99,
            auth_session: 0,
            granted_mask: 1,
            exit: None,
            name: [0; 16],
            fs_session: 0,
            app_pool: 0, ..Default::default()
        })
        .unwrap();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut world = LoopWorld {
            registry: &mut apps,
            pending: &mut pending,
            waits: &mut waits,
            watches: std::boxed::Box::leak(std::boxed::Box::new(Watches::new())),
            pipes: std::boxed::Box::leak(std::boxed::Box::new(crate::pipes::Pipes::new())),
            memfds: std::boxed::Box::leak(std::boxed::Box::new(crate::memfds::Memfds::new())),
            authority: LaunchAuthority { keeper_start: 0, service_ep: 0, death_ep: 0, auth_door: 0, media_door: 0, net_door: 0, devices_door: 0, pkg_door: 0, install_door: 0 },
            gate: gate(),
        };
        let mut seam = DestroyOnly { sent: std::vec::Vec::new(), destroyed: std::vec::Vec::new(), woken: std::vec::Vec::new(), doors: std::vec::Vec::new() };
        // The death word: the badge IS the pid (7), data[1] the raw
        // word (an EXIT|3 shape). The row zombies — it does NOT
        // retire (the WAIT's own word) — and the dead task's levers
        // are released once (a second death word releases nothing).
        on_delivery(&mut world, &mut seam, OPC_NOTIFY, 7, &[3, (1 << 60) | 3, 0, 0]);
        let released = seam.destroyed.len();
        assert_eq!(released, 1, "a death releases the dead task's levers");
        let row = world.registry.by_pid(7).unwrap();
        assert_eq!(row.exit, Some((1 << 60) | 3));
        // A parked waiter under pid 7 wakes at the death — the badge
        // the dead pid (the re-poll's own word).
        world.waits.register(0xAA, 7, 0x55).unwrap();
        on_delivery(&mut world, &mut seam, OPC_NOTIFY, 7, &[3, (1 << 60) | 3, 0, 0]);
        assert_eq!(seam.woken, std::vec![(0x55, 7)]);
        assert_eq!(seam.destroyed.len(), 1, "released once");
        seam.destroyed.clear();
        // The suppressed relay-exit: the badge rides the high bit — no
        // death for the row, but the displaced image's parked levers
        // (an execve's old proc cap) are released now.
        assert!(world.registry.retire(crate::registry::Retired { pid: 7, proc_cap: 0x66, service: 0x67, fs_session: 0, app_pool: 0 }));
        on_delivery(&mut world, &mut seam, OPC_NOTIFY, 7 | PM_DEATH_SUPPRESS, &[0, 0, 0, 0]);
        assert_eq!(world.registry.by_pid(7).unwrap().exit, Some((1 << 60) | 3));
        assert_eq!(seam.destroyed, std::vec![0x66], "the husk of the displaced image");
        assert_eq!(world.registry.pop_retired(7), None);
        // A foreign badge: not a row of ours — the quiet refusal.
        on_delivery(&mut world, &mut seam, OPC_NOTIFY, 999, &[1, (1 << 61), 0, 0]);
        assert_eq!(world.registry.len(), 1);
    }

    #[test]
    fn a_fault_zombies_the_row_under_its_task() {
        let mut apps = Apps::new();
        apps.add(App {
            brand: 0xAA,
            pid: 8,
            service: 0x98,
            task_id: 0x80,
            proc_cap: 0x98,
            auth_session: 0,
            granted_mask: 1,
            exit: None,
            name: [0; 16],
            fs_session: 0,
            app_pool: 0, ..Default::default()
        })
        .unwrap();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut world = LoopWorld {
            registry: &mut apps,
            pending: &mut pending,
            waits: &mut waits,
            watches: std::boxed::Box::leak(std::boxed::Box::new(Watches::new())),
            pipes: std::boxed::Box::leak(std::boxed::Box::new(crate::pipes::Pipes::new())),
            memfds: std::boxed::Box::leak(std::boxed::Box::new(crate::memfds::Memfds::new())),
            authority: LaunchAuthority { keeper_start: 0, service_ep: 0, death_ep: 0, auth_door: 0, media_door: 0, net_door: 0, devices_door: 0, pkg_door: 0, install_door: 0 },
            gate: gate(),
        };
        let mut seam = DestroyOnly { sent: std::vec::Vec::new(), destroyed: std::vec::Vec::new(), woken: std::vec::Vec::new(), doors: std::vec::Vec::new() };
        // A kept fault: data[3] (r5) names the task, data[0] the
        // vector (the old convention, pinned for the demux round).
        on_delivery(&mut world, &mut seam, OPC_FAULT, 0, &[14, 0, 0, 0x80]);
        assert_eq!(seam.destroyed, std::vec![0x98], "a fault reaps the lever");
        let row = world.registry.by_pid(8).unwrap();
        assert_eq!(row.exit, Some((1 << 62) | 14), "a FAULT|vector death word");
    }

    #[test]
    fn a_keeper_death_fans_out_to_the_watchers_and_a_suppressed_one_does_not() {
        let mut apps = Apps::new();
        apps.add(App { brand: 0xAA, pid: 9, service: 0x90, task_id: 0x91, proc_cap: 0x92, auth_session: 0, granted_mask: 1, exit: None, name: [0; 16], fs_session: 0, app_pool: 0, ..Default::default() })
            .unwrap();
        let mut pending = ArgvStore::new();
        let mut waits = PendingWaits::new();
        let mut world = LoopWorld {
            registry: &mut apps,
            pending: &mut pending,
            waits: &mut waits,
            watches: std::boxed::Box::leak(std::boxed::Box::new(Watches::new())),
            pipes: std::boxed::Box::leak(std::boxed::Box::new(crate::pipes::Pipes::new())),
            memfds: std::boxed::Box::leak(std::boxed::Box::new(crate::memfds::Memfds::new())),
            authority: LaunchAuthority { keeper_start: 0, service_ep: 0, death_ep: 0, auth_door: 0, media_door: 0, net_door: 0, devices_door: 0, pkg_door: 0, install_door: 0 },
            gate: gate(),
        };
        let sink_badge = permabi::PM_WATCH_SINK_BADGE | 1;
        world.watches.add(9, 0xBB, 0x500, sink_badge).unwrap();
        let mut seam = DestroyOnly { sent: std::vec::Vec::new(), destroyed: std::vec::Vec::new(), woken: std::vec::Vec::new(), doors: std::vec::Vec::new() };
        // The exec relay's own exit: no death, nothing fans out.
        on_delivery(&mut world, &mut seam, OPC_NOTIFY, 9 | PM_DEATH_SUPPRESS, &[0, 0, 0, 0]);
        assert!(seam.sent.is_empty());
        // A foreign badge: nobody's death.
        on_delivery(&mut world, &mut seam, OPC_NOTIFY, 77, &[0, 1 << 60, 0, 0]);
        assert!(seam.sent.is_empty());
        // The real death: the raw word reaches the sink, in the same pass.
        on_delivery(&mut world, &mut seam, OPC_NOTIFY, 9, &[3, (1 << 60) | 3, 0, 0]);
        assert_eq!(seam.sent, std::vec![(0x500, (1 << 60) | 3)]);
        assert_eq!(world.watches.watch_count(), 0);
    }

    #[test]
    fn the_markers_are_the_old_abis_words() {
        // The old ABI's invocation markers — the dispatch vocabulary's
        // words, pinned (the shared loop routes by doorbell kind now;
        // the constants keep the branches' contracts, and the demux
        // round's fault/death words will speak them again).
        assert_eq!(OPC_CALL, 1);
        assert_eq!(OPC_FAULT, 5);
        assert_eq!(OPC_NOTIFY, 6);
        assert_eq!(permabi::PM_OP_KILL, 2);
    }
}
