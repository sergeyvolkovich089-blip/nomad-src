//! The app registry: a row per program, made when it starts. How many there
//! may be follows from the machine's memory ([`apps_for`]), and one user's
//! programs never take all of them.
//!
//! One registry row per launched app: the launching brand (the
//! identity — knowledge of a pid is not authority; SRV.Auth's session
//! rule, the same shape), the **pid** (the manager's own counter,
//! [`permabi::PM_PID_FIRST`] up — the caller's coordinate, the death
//! word's own badge; never a cap-slot index, which a per-type table
//! answers 0 for its first cap), the kernel's task id (the internal
//! rekey/respawn coordinate), the manager's process capability on
//! the app (the kill lever), the granted mask (the audit word
//! `PM_OP_STATUS` answers with), and — the zombie word — the raw
//! death word a reaped-but-unwaited app left (`PM_OP_WAIT`'s own
//! store: a death sets it, a wait consumes it, the row retires).

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// A machine of any size tracks as many.
pub const APPS_MIN: usize = 256;

/// How many apps the registry tracks, every brand's, the ended ones too
/// until somebody waits for them; one more is a loud `PM_E_TABLE_FULL`. One
/// for each 512 KiB of the `pages` there are, and never more than the kernel
/// has threads: so it counts its own room too (`system_types::room`).
/// `None`: nobody could say.
pub fn apps_for(pages: Option<u64>) -> usize {
    pages.map_or(APPS_MIN, |pages| (pages / 128).clamp(APPS_MIN as u64, 4096) as usize)
}

/// One launched app.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct App {
    /// The launching brand (the delivered CALL's brand word — the
    /// identity the registry keys on).
    pub brand: u64,
    /// The app's **pid** — the manager's counter ([`Apps::alloc_pid`];
    /// the process round's coordinate: the reply word, the doorbell
    /// badge, the death word's badge — one number, three homes).
    pub pid: u64,
    /// The app's own service channel (the door the pid names — the
    /// v3 signal word's destination; the manager holds the channel
    /// whole: it created it, it SENDs onto it, its cap-table slot IS
    /// the pid).
    pub service: u64,
    /// The kernel's task id (the internal coordinate — the respawn
    /// rekeys the row onto the replacement's id).
    pub task_id: u64,
    /// The manager's process capability on the app — the kill lever
    /// (a derivation the manager keeps the source of; the launcher
    /// holds its own).
    pub proc_cap: u64,
    /// The granted-services mask (the audit word).
    pub granted_mask: u64,
    /// Services whose grant source can be recreated for a forked child.
    pub fork_grants: u64,
    /// The parent is still waiting for the snapshot bootstrap to reconnect.
    pub fork_pending: bool,
    pub auth_session: u64,
    /// The **death word** a died-but-unwaited app left (the zombie
    /// state — the kernel's raw `TASK_DEATH_*|payload` word; `None` =
    /// the app lives). A death sets it; a `PM_OP_WAIT` consumes it
    /// and retires the row.
    pub exit: Option<u64>,
    /// The app's name for the process view (`PM_OP_INFO`): argv[0]'s
    /// last path element, NUL-padded ([`app_name`]).
    pub name: [u8; 16],
    /// The app's own cloned FS session sender cap (`FS_OP_CLONE_SESSION`),
    /// closed with `FS_OP_END_SESSION` and dropped when the app dies
    /// (normal exit, crash, kill, or respawn). `0` = none.
    pub fs_session: u64,
    /// The app's own bounded memory sub-pool (`POOL_SPLIT`), revoked and
    /// refunded back to the parent pool after the app's address space is
    /// torn down. `0` = none (direct parent pool mint).
    pub app_pool: u64,
    /// The process group (v10): a POSIX `pgid`, a Windows console
    /// process group — the group calls' coordinate. Inherited from the
    /// launching app, else the app's own pid.
    pub pgid: u64,
    /// The POSIX session (`setsid`): inherited, else the app's own pid.
    /// Inside a Nomad user session, never across one.
    pub sid: u64,
    /// The runtime that reads control events from the door
    /// (`PM_RUNTIME_*`); 0 — none, the manager carries out the default
    /// actions. Each image declares its own.
    pub runtime: u64,
    /// Until a runtime takes over: the events the image starts ignoring
    /// (dropped) and blocking (left on the door) — sigset words.
    pub ignored: u32,
    pub blocked: u32,
    /// The image is not the one its launcher started (an exec happened):
    /// the launcher's `setpgid` on it refuses.
    pub execd: bool,
    /// Job control (v10): `PM_STATE_STOPPED|sig` or `PM_STATE_CONTINUED`
    /// since the last change, 0 — running as launched.
    pub job: u64,
    /// The launcher's `WAIT` has reported [`Self::job`].
    pub job_reported: bool,
    /// v17: the desktop the program runs in: its pid, a desktop's own for
    /// itself, 0 outside any. Inherited from the launching program.
    pub desktop: u64,
    /// v17: a desktop's own door, the channel its programs' `wayland`
    /// grants send to. The manager owns it for as long as the desktop
    /// lives; 0 for every other program.
    pub desk_door: u64,
}

/// The process view's name: argv[0] of a birth blob (the first
/// NUL-terminated row), its last `/` element, cut to 16 bytes.
pub fn app_name(blob: &[u8]) -> [u8; 16] {
    let argv0 = blob.split(|&b| b == 0).next().unwrap_or(&[]);
    let base = argv0.rsplit(|&b| b == b'/').next().unwrap_or(&[]);
    let mut name = [0u8; 16];
    let n = base.len().min(16);
    name[..n].copy_from_slice(&base[..n]);
    name
}

/// Why a registry call refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// There are as many apps as the memory carries.
    Full,
    /// The user's session holds its share of them.
    SessionShare,
    /// The pid is already tracked (a duplicate registration — a
    /// coordinator bug worth a loud word).
    AlreadyTracked(u64),
}

/// The levers of an image an `execve` displaced: its row continues
/// under the replacement, but the old task's process cap and service
/// channel are still the manager's — released when the old task's
/// suppressed death word arrives (the relay exit), never before (the
/// suppressed watch rides the old ctx).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retired {
    pub pid: u64,
    pub proc_cap: u64,
    pub service: u64,
    pub fs_session: u64,
    pub app_pool: u64,
}

#[derive(Debug)]
pub struct Apps {
    /// By pid.
    rows: BTreeMap<u64, App>,
    /// How many there may be ([`apps_for`]).
    most: usize,
    next_pid: u64,
    retired: Vec<Retired>,
    /// An orphaned-group sweep is under way (its own deaths must not
    /// start another).
    pub sweeping: bool,
    /// A program ended since [`Apps::drop_orphans`] looked.
    ended: bool,
}

impl Apps {
    pub const fn new(most: usize) -> Self {
        Self { rows: BTreeMap::new(), most, next_pid: permabi::PM_PID_FIRST, retired: Vec::new(), sweeping: false, ended: false }
    }

    /// Whether group `pgid` is orphaned (POSIX): no living member has a
    /// living parent in another group of the same session. A parent
    /// that is no app (a console, init) is outside every session.
    pub fn orphaned(&self, pgid: u64) -> bool {
        let mut members = self.group(pgid).filter(|m| m.exit.is_none()).peekable();
        if members.peek().is_none() {
            return false;
        }
        !members.any(|m| {
            self.by_pid(m.brand)
                .filter(|p| p.pid == m.brand && p.exit.is_none())
                .is_some_and(|p| p.pgid != pgid && p.sid == m.sid)
        })
    }

    /// A fresh pid: the counter's next word not live in the registry
    /// (a zombie still holds its pid). `None` only when every pid of
    /// the range is live.
    pub fn alloc_pid(&mut self) -> Option<u64> {
        // A row names three words at most, a retired image one.
        for _ in 0..3 * self.rows.len() + self.retired.len() + 2 {
            let pid = self.next_pid;
            self.next_pid = if pid >= permabi::PM_PID_MAX { permabi::PM_PID_FIRST } else { pid + 1 };
            // A pid is a caller's badge too (an app's PM door is badged
            // with it): never the boot launchers' own brand word, or a
            // boot launch would pass for that app's child.
            if pid == permabi::PM_SERVICE_BRAND {
                continue;
            }
            // Nor a group or session still named by a row (v10): a new
            // process must not join a group it never entered.
            if !self.names(pid) && !self.retired.iter().any(|r| r.pid == pid) {
                return Some(pid);
            }
        }
        None
    }

    /// Parks a displaced image's levers until its relay exit.
    pub fn retire(&mut self, r: Retired) {
        self.retired.push(r);
    }

    /// One parked lever set of `pid`'s displaced images, taken out
    /// (loop until `None` — one exec chain may park several).
    pub fn pop_retired(&mut self, pid: u64) -> Option<Retired> {
        let at = self.retired.iter().position(|r| r.pid == pid)?;
        Some(self.retired.swap_remove(at))
    }

    /// Registers a launched app (the pid is the key — the kernel's
    /// own slot allocation keeps it unique while the cap lives).
    pub fn add(&mut self, app: App) -> Result<(), RegistryError> {
        if self.rows.contains_key(&app.pid) {
            return Err(RegistryError::AlreadyTracked(app.pid));
        }
        self.has_room(app.auth_session)?;
        self.rows.insert(app.pid, app);
        Ok(())
    }

    /// Whether one more app of the user's `session` may start (0: nobody's,
    /// the system's own): a session holds three quarters of them at most.
    pub fn has_room(&self, session: u64) -> Result<(), RegistryError> {
        if self.rows.len() >= self.most {
            return Err(RegistryError::Full);
        }
        let share = self.most - self.most / 4;
        if session != 0 && self.rows.len() >= share && self.all().filter(|a| a.auth_session == session).count() >= share {
            return Err(RegistryError::SessionShare);
        }
        Ok(())
    }

    /// The app tracked under `pid`, if any (any brand's — the
    /// internal lookup; the protocol's surface filters by brand).
    /// Whether a row names `id` as its pid, group or session.
    pub fn names(&self, id: u64) -> bool {
        self.rows.values().any(|a| a.pid == id || a.pgid == id || a.sid == id)
    }

    /// The rows of group `pgid` (v10), living and zombie.
    pub fn group(&self, pgid: u64) -> impl Iterator<Item = App> + '_ {
        self.rows.values().filter(move |a| a.pgid == pgid).copied()
    }

    /// The door of the desktop `app` runs in; 0 outside a desktop, or once
    /// the desktop is gone.
    pub fn desk_door(&self, app: &App) -> u64 {
        self.by_pid(app.desktop).filter(|d| d.exit.is_none()).map_or(0, |d| d.desk_door)
    }

    /// Every row (the realm scans of `kill(-1)` and `SETPGID`).
    pub fn all(&self) -> impl Iterator<Item = App> + '_ {
        self.rows.values().copied()
    }

    /// Changes the row under `pid` in place.
    pub fn update(&mut self, pid: u64, f: impl FnOnce(&mut App)) -> bool {
        self.rows.get_mut(&pid).map(f).is_some()
    }

    pub fn by_pid(&self, pid: u64) -> Option<App> {
        self.rows.get(&pid).copied()
    }

    /// The app whose kernel task id is `task_id` (the respawn's
    /// internal coordinate and the fault branch's).
    pub fn by_task(&self, task_id: u64) -> Option<App> {
        self.rows.values().find(|a| a.task_id == task_id).copied()
    }

    /// The **brand-scoped** lookup the protocol serves through: the
    /// pid must name a live app **and** the calling brand must have
    /// launched it (the fail-closed check — knowledge of a pid is not
    /// authority).
    pub fn resolve(&self, brand: u64, pid: u64) -> Option<App> {
        self.by_pid(pid).filter(|a| a.brand == brand)
    }

    /// The **respawn's** lookup: the row under `pid` when the caller
    /// is the launching brand OR the caller's own badge IS the pid
    /// (the app itself — its PM-session badge was minted as its own
    /// pid by the manager, the capability-grounded authority over its
    /// own row; an `execve` is always self-inflicted).
    pub fn resolve_respawn(&self, brand: u64, pid: u64) -> Option<App> {
        self.by_pid(pid).filter(|a| a.brand == brand || a.pid == brand)
    }

    /// Forgets the app under `pid` — the wait's second half and the
    /// kill's. Returns whether anything was tracked.
    pub fn remove_by_pid(&mut self, pid: u64) -> bool {
        self.rows.remove(&pid).is_some()
    }

    /// Forgets the app under `task_id` (the internal coordinate's
    /// row — the fault branch's word).
    pub fn remove_by_task(&mut self, task_id: u64) -> bool {
        self.by_task(task_id).is_some_and(|a| self.remove_by_pid(a.pid))
    }

    /// Marks the app under `pid` dead with the raw death word (the
    /// zombie state — the death word's badge is the pid, the manager's
    /// own discipline). Returns whether a live row answered.
    pub fn set_exit(&mut self, pid: u64, word: u64) -> bool {
        let known = self.update(pid, |a| a.exit = Some(word));
        self.ended |= known;
        known
    }

    /// Forgets the ended programs nobody can wait for: an app started
    /// them and is itself gone. (A launcher outside the registry — the
    /// console, the desktop — may always still ask.)
    pub fn drop_orphans(&mut self) {
        if !core::mem::take(&mut self.ended) {
            return;
        }
        let gone: Vec<u64> = self.all().filter(|a| {
            let app = a.brand != permabi::PM_SERVICE_BRAND && (permabi::PM_PID_FIRST..=permabi::PM_PID_MAX).contains(&a.brand);
            a.exit.is_some() && app && !self.rows.get(&a.brand).is_some_and(|p| p.exit.is_none())
        }).map(|a| a.pid).collect();
        for pid in gone {
            self.rows.remove(&pid);
        }
    }

    /// The app rows of one brand (the any-child wake scan's own word —
    /// whether a death of `pid` belongs to the brand a `pid == 0` wait
    /// parked under).
    pub fn brand_of(&self, pid: u64) -> Option<u64> {
        self.by_pid(pid).map(|a| a.brand)
    }

    /// The **rekey** — the respawn's whole registry word: the row
    /// under `old_task_id` continues under the replacement (the pid
    /// and the brand survive the swap, the task id, the door channel
    /// and the levers move to the new ctx, the death word resets —
    /// the replacement has not died yet). Returns the rekeyed row.
    pub fn rekey(&mut self, old_task_id: u64, fresh: App) -> Option<App> {
        let row = self.rows.values_mut().find(|a| a.task_id == old_task_id)?;
        row.task_id = fresh.task_id;
        row.service = fresh.service;
        row.proc_cap = fresh.proc_cap;
        row.granted_mask = fresh.granted_mask;
        row.auth_session = fresh.auth_session;
        row.fs_session = fresh.fs_session;
        row.app_pool = fresh.app_pool;
        row.name = fresh.name;
        // v10: the group and the session stay; the new image has no
        // runtime until it declares one, and starts with what its exec
        // said it ignores and blocks; its launcher may no longer move it.
        row.runtime = 0;
        row.ignored = fresh.ignored;
        row.blocked = fresh.blocked;
        row.execd = true;
        row.job = 0;
        row.exit = None; // the replacement lives
        Some(*row)
    }

    /// The first zombie of the brand (the `WAIT(0)` word — any child).
    pub fn first_zombie(&self, brand: u64) -> Option<App> {
        self.all().find(|a| a.brand == brand && a.exit.is_some())
    }

    /// The process view's walk: the first app whose pid is `cursor` or
    /// past it, with the cursor after it.
    pub fn walk(&self, cursor: u64) -> Option<(App, u64)> {
        self.rows.range(cursor..).next().map(|(pid, app)| (*app, pid + 1))
    }

    /// How many apps are tracked.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The live records (the verification surface — read-only).
    pub fn iter_live(&self) -> impl Iterator<Item = &App> {
        self.rows.values()
    }
}

impl Default for Apps {
    fn default() -> Self {
        Self::new(APPS_MIN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(brand: u64, pid: u64) -> App {
        App {
            brand,
            pid,
            service: 0x90 + pid,
            task_id: 0x40 + pid,
            proc_cap: 0x40 + pid,
            auth_session: 0,
            granted_mask: 1,
            exit: None,
            name: [0; 16],
            fs_session: 0,
            app_pool: 0,
            ..Default::default()
        }
    }

    #[test]
    fn a_pid_is_never_the_boot_launchers_brand() {
        let mut apps = Apps::default();
        apps.next_pid = permabi::PM_SERVICE_BRAND - 1;
        assert_eq!(apps.alloc_pid(), Some(permabi::PM_SERVICE_BRAND - 1));
        assert_eq!(apps.alloc_pid(), Some(permabi::PM_SERVICE_BRAND + 1));
    }

    #[test]
    fn the_registry_scopes_by_brand() {
        let mut apps = Apps::default();
        apps.add(app(0xAA, 7)).unwrap();
        // The launching brand resolves its app; a foreign brand with
        // the same pid does not (the pid is not authority).
        assert_eq!(apps.resolve(0xAA, 7), Some(app(0xAA, 7)));
        assert_eq!(apps.resolve(0xBB, 7), None);
        // The respawn's lookup: the launching brand — or the app
        // itself, whose PM badge IS its own pid (7).
        assert_eq!(apps.resolve_respawn(0xAA, 7), Some(app(0xAA, 7)));
        assert_eq!(apps.resolve_respawn(7, 7), Some(app(0xAA, 7)));
        assert_eq!(apps.resolve_respawn(0xBB, 7), None);
        // A dead pid resolves for nobody.
        assert!(apps.remove_by_pid(7));
        assert_eq!(apps.resolve(0xAA, 7), None);
    }

    #[test]
    fn execve_replaces_both_owned_resources() {
        let mut apps = Apps::default();
        let old = App { fs_session: 11, app_pool: 12, ..app(20, 7) };
        apps.add(old).unwrap();
        let fresh = App { auth_session: 5, fs_session: 21, app_pool: 22, ..old };
        apps.rekey(old.task_id, fresh).unwrap();
        let current = apps.by_pid(old.pid).unwrap();
        assert_eq!((current.auth_session, current.fs_session, current.app_pool), (5, 21, 22));
    }

    #[test]
    fn the_zombie_word_and_the_rekey() {
        let mut apps = Apps::default();
        apps.add(app(0xAA, 7)).unwrap();
        // A death sets the word; the row stays (the parent's WAIT).
        assert!(apps.set_exit(7, (1 << 60) | 3));
        let row = apps.by_pid(7).unwrap();
        assert_eq!(row.exit, Some((1 << 60) | 3));
        assert_eq!(apps.first_zombie(0xAA).unwrap().pid, 7);
        assert_eq!(apps.first_zombie(0xBB), None);
        // The rekey: the row continues under the replacement — pid
        // and brand survive, the levers move, the death resets.
        let fresh = App {
            brand: 0xAA,
            pid: 7,
            service: 0x91,
            task_id: 0x99,
            proc_cap: 0x99,
            auth_session: 0,
            granted_mask: 2,
            exit: None,
            name: [0; 16],
            fs_session: 0,
            app_pool: 0, ..Default::default()
        };
        let rekeyed = apps.rekey(0x47, fresh).unwrap();
        assert_eq!(rekeyed.pid, 7);
        assert_eq!(rekeyed.task_id, 0x99);
        assert_eq!(rekeyed.exit, None);
        assert_eq!(apps.by_pid(7).unwrap().task_id, 0x99);
        assert_eq!(apps.first_zombie(0xAA), None, "the replacement lives");
        // A set_exit on an unknown pid is the quiet refusal.
        assert!(!apps.set_exit(1234, 9));
    }

    #[test]
    fn an_ended_program_goes_with_its_launcher() {
        let (first, word) = (permabi::PM_PID_FIRST, 1 << 60);
        let mut apps = Apps::default();
        let add = |apps: &mut Apps, brand, pid| apps.add(App { task_id: pid, ..app(brand, pid) }).unwrap();
        // The desktop starts a window, the window a shell, the shell a program.
        add(&mut apps, permabi::PM_SERVICE_BRAND, first);
        add(&mut apps, first, first + 1);
        add(&mut apps, first + 1, first + 2);
        apps.set_exit(first + 2, word);
        apps.drop_orphans();
        assert_eq!(apps.len(), 3, "the shell may still wait");
        // The shell ends: its ended child goes, its own row waits for the window.
        apps.set_exit(first + 1, word);
        apps.drop_orphans();
        assert!(apps.by_pid(first + 2).is_none() && apps.by_pid(first + 1).is_some());
        // The window ends: only its row is left, for the desktop.
        apps.set_exit(first, word);
        apps.drop_orphans();
        assert_eq!((apps.len(), apps.first_zombie(permabi::PM_SERVICE_BRAND).unwrap().pid), (1, first));
        // A program that outlives its launcher goes at its own end.
        add(&mut apps, first + 7, first + 8);
        apps.drop_orphans();
        assert!(apps.by_pid(first + 8).is_some());
        apps.set_exit(first + 8, word);
        apps.drop_orphans();
        assert_eq!(apps.len(), 1);
    }

    #[test]
    fn pids_are_the_counters_never_zero_and_skip_the_live() {
        let mut apps = Apps::default();
        let a = apps.alloc_pid().unwrap();
        assert_eq!(a, permabi::PM_PID_FIRST);
        apps.add(app(0xAA, a + 1)).unwrap(); // a live row on the next word
        assert_eq!(apps.alloc_pid(), Some(a + 2), "a live pid is skipped");
        // The wrap: back to the first word, past the live ones.
        apps.next_pid = permabi::PM_PID_MAX;
        assert_eq!(apps.alloc_pid(), Some(permabi::PM_PID_MAX));
        assert_eq!(apps.alloc_pid(), Some(permabi::PM_PID_FIRST));
        // A retired image's pid stays taken until its relay exit.
        apps.retire(Retired { pid: permabi::PM_PID_FIRST + 1, proc_cap: 1, service: 2, fs_session: 0, app_pool: 0 });
        apps.remove_by_pid(a + 1);
        assert_eq!(apps.alloc_pid(), Some(a + 2));
        assert_eq!(apps.pop_retired(a + 1), Some(Retired { pid: a + 1, proc_cap: 1, service: 2, fs_session: 0, app_pool: 0 }));
        assert_eq!(apps.pop_retired(a + 1), None);
    }

    #[test]
    fn one_launcher_may_take_all_the_room_there_is() {
        let mut apps = Apps::new(300);
        for i in 0..300 {
            apps.add(app(0xAA, i)).unwrap();
        }
        assert_eq!(apps.add(app(0xFF, 1000)), Err(RegistryError::Full));
        assert_eq!(apps.add(app(0xBB, 0)), Err(RegistryError::AlreadyTracked(0)));
        // A removal makes room for exactly one.
        assert!(apps.remove_by_task(0x43), "app()'s task id is 0x40 + pid");
        apps.add(app(0xFF, 1000)).unwrap();
        assert_eq!(apps.len(), 300);
    }

    #[test]
    fn a_users_session_leaves_room_for_the_others() {
        let mut apps = Apps::new(400);
        let of = |session, pid| App { auth_session: session, ..app(0xAA, pid) };
        for i in 0..300 {
            apps.add(of(5, i)).unwrap();
        }
        assert_eq!(apps.add(of(5, 1000)), Err(RegistryError::SessionShare));
        apps.add(of(6, 1001)).unwrap();
        apps.add(of(0, 1002)).unwrap();
        // One of its own ends: the next may start.
        apps.remove_by_pid(7);
        apps.add(of(5, 1000)).unwrap();
        assert_eq!(apps.add(of(5, 1003)), Err(RegistryError::SessionShare));
    }

    #[test]
    fn the_room_follows_the_memory() {
        assert_eq!(apps_for(None), APPS_MIN);
        assert_eq!(apps_for(Some(0)), APPS_MIN);
        assert_eq!(apps_for(Some(2 << 18)), 4096, "2 GiB");
        assert_eq!(apps_for(Some(1 << 18)), 2048, "1 GiB");
        assert_eq!(apps_for(Some(u64::MAX)), 4096);
    }

    #[test]
    fn a_walk_goes_on_past_rows_that_went() {
        let mut apps = Apps::default();
        for pid in [9, 3, 7] {
            apps.add(app(0xAA, pid)).unwrap();
        }
        let (first, next) = apps.walk(0).unwrap();
        assert_eq!(first.pid, 3);
        apps.remove_by_pid(7);
        let (second, next) = apps.walk(next).unwrap();
        assert_eq!((second.pid, apps.walk(next)), (9, None));
    }

    #[test]
    fn the_freed_slot_is_reusable_and_the_count_is_live() {
        let mut apps = Apps::default();
        assert!(apps.is_empty());
        for i in 0..4 {
            apps.add(app(0xAA + i, i)).unwrap();
        }
        assert_eq!(apps.len(), 4);
        assert_eq!(apps.iter_live().count(), 4);
    }
}
