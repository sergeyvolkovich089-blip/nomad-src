//! `srv-pkg`: the one authority over `/apps`, without the system around it.
//!
//! [`PkgServer`] is the front: it answers questions from its own copy of the
//! state, keeps the transactions and the queue of jobs, and never waits.
//! [`Worker`] does the jobs on a second thread. Between them are [`Lane`] (one
//! order out, one outcome back) and [`Progress`].
//!
//! Who may do what is in `include/proto/pkg.nidl`.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod jobs;
mod worker;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use npkg_format::{hex_decode_32_lower, hex_encode};
use npkg_store::{InstallOptions, PkgFs, Source, StoreError, StoreReader, StoreRecord, TxnOptions};
use npkg_trust::{TrustError, TrustOracle};
use pkgabi::*;

use jobs::{Jobs, NOBODY};
use worker::{OPENING, changes, lines, plain};
pub use worker::{ARCHIVES_MAX, Done, Order, Outcome, Progress, Step, Work, Worker, WorkerIo};

pub const MAX_WATCHERS: usize = 32;
/// Packages in one transaction.
const MAX_STEPS: usize = 64;
/// Transactions opened by clients without rights, together.
const MAX_TEST_TXNS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Yes,
    Full,
    Dead,
}

/// The front's effects on what the clients convey.
#[allow(clippy::result_unit_err)]
pub trait ServerIo {
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<usize, ()>;
    fn write_frame(&mut self, cap: u64, data: &[u8]) -> Result<(), ()>;
    fn drop_cap(&mut self, cap: u64);
    /// Whether `cap` leads to the system's `srv-fs`. The worker waits for the
    /// answer of whoever is behind it.
    fn is_fs(&mut self, cap: u64) -> bool;
    fn send_word(&mut self, cap: u64, word: u64) -> Sent;
    fn now_ns(&self) -> Option<u64>;
}

/// The way to the worker. The next order goes out after the outcome of the last.
pub trait Lane {
    fn start(&mut self, order: Order);
    fn finished(&mut self) -> Option<Outcome>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub data: [u64; 4],
}

/// `r0`, `r1` or a status.
type Reply = Result<(u64, u64), u64>;

fn answer(tag: u64, reply: Reply) -> Answer {
    Answer {
        data: match reply {
            Ok((r0, r1)) => [tag, PKG_OK, r0, r1],
            Err(status) => [tag, status, 0, 0],
        },
    }
}

struct Txn {
    id: u64,
    owner: u64,
    flags: u64,
    steps: Vec<Step>,
}

struct Watcher {
    badge: u64,
    cap: u64,
    custom_word: u64,
}

/// The sender of a client's FS session (ATTACH_FS).
struct FsDoor {
    badge: u64,
    cap: u64,
    /// The client is gone or has sent another one: goes when no job needs it.
    left: bool,
}

/// A client parked in JOB_WAIT. `W` is where its answer goes.
struct Waiter<W> {
    to: W,
    badge: u64,
    tag: u64,
    job: u64,
    seen: u64,
}

pub struct PkgServer<F: PkgFs, T: TrustOracle, IO: ServerIo, L: Lane, W> {
    pub store: StoreReader<F, T>,
    pub io: IO,
    pub lane: L,
    /// PKG_OK, or why the store is not open.
    closed: u64,
    progress: Arc<Progress>,
    sources: Vec<Source>,
    /// Counts the states: a text that goes over pages is of one state.
    revision: u32,
    jobs: Jobs,
    txns: Vec<Txn>,
    next_txn: u64,
    doors: Vec<FsDoor>,
    watchers: Vec<Watcher>,
    waiters: Vec<Waiter<W>>,
    ready: Vec<(W, Answer)>,
}

impl<F: PkgFs, T: TrustOracle, IO: ServerIo, L: Lane, W> PkgServer<F, T, IO, L, W> {
    /// The store is taken for open when the worker says so
    /// ([`Outcome::opened`]). `epoch`: any number that no earlier life of the
    /// server had.
    pub fn new(store: StoreReader<F, T>, io: IO, lane: L, progress: Arc<Progress>, epoch: u32) -> Self {
        Self {
            store,
            io,
            lane,
            closed: PKG_E_NO_STORE,
            progress,
            sources: Vec::new(),
            revision: 1,
            jobs: Jobs::new(epoch),
            txns: Vec::new(),
            next_txn: 1,
            doors: Vec::new(),
            watchers: Vec::new(),
            waiters: Vec::new(),
            ready: Vec::new(),
        }
    }

    /// One request `[op, tag, a, b]`. `None`: the answer comes later, through
    /// [`Self::take_ready`], to `to`; without a `to` nobody waits.
    pub fn serve(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4], to: Option<W>) -> Option<Answer> {
        let [op, tag, a, b] = data;
        let kept = matches!(op, PKG_OP_WATCH | PKG_OP_ATTACH_FS);
        let reply = match op {
            PKG_OP_WATCH => self.watch(badge, a, caps[0]),
            PKG_OP_ATTACH_FS => self.attach_fs(badge, caps[0]),
            _ if self.closed != PKG_OK => Err(self.closed),
            PKG_OP_JOB_WAIT => {
                let now = self.wait_reply(a, b);
                match (now, to) {
                    (Some(reply), _) => reply,
                    (None, Some(to)) => {
                        self.waiters.push(Waiter { to, badge, tag, job: a, seen: b });
                        self.drop_caps(&caps);
                        return None;
                    }
                    (None, None) => Ok((0, 0)),
                }
            }
            PKG_OP_VERIFY => self.verify(badge, caps[0]),
            PKG_OP_AUDIT => self.add_job(badge, Work::Audit, VOID_CAP),
            PKG_OP_INSPECT => {
                self.fs_of(badge).and_then(|fs| self.add_job(badge, Work::Inspect(a), fs))
            }
            PKG_OP_TXN_BEGIN => self.txn_begin(badge, a),
            PKG_OP_TXN_ADD => self.fs_of(badge).and_then(|_| self.txn_step(badge, a, Step::Install(b))),
            PKG_OP_TXN_REMOVE => {
                self.read_query(caps[0]).and_then(|name| self.txn_step(badge, a, Step::Remove(name)))
            }
            PKG_OP_TXN_COMMIT => self.txn_commit(badge, a),
            PKG_OP_TXN_ABORT => self.take_txn(badge, a).map(|_| (0, 0)),
            PKG_OP_ROLLBACK | PKG_OP_GC | PKG_OP_SOURCE_SET | PKG_OP_SOURCE_REMOVE if !is_admin(badge) => Err(PKG_E_DENIED),
            PKG_OP_ROLLBACK => self.add_job(badge, Work::Rollback(a), VOID_CAP),
            PKG_OP_GC => self.add_job(badge, Work::Gc(a as usize), VOID_CAP),
            PKG_OP_SOURCE_SET => self.set_source(badge, a, caps[0]),
            PKG_OP_SOURCE_REMOVE => self.read_query(caps[0]).and_then(|key| {
                let key = hex_decode_32_lower(&key).ok_or(PKG_E_BAD_FRAME)?;
                self.add_job(badge, Work::RemoveSource(key), VOID_CAP)
            }),
            PKG_OP_JOB_STATUS => self.job_status(badge, a, caps[0]),
            PKG_OP_JOB_TEXT => match self.jobs.get(a) {
                None => Err(PKG_E_NOT_FOUND),
                Some(job) if job.owner != badge && !is_admin(badge) => Err(PKG_E_DENIED),
                Some(job) => write_page(&mut self.io, caps[0], &job.text, 1, b),
            },
            PKG_OP_JOB_CANCEL => match self.jobs.get(a) {
                None => Err(PKG_E_NOT_FOUND),
                Some(job) if job.owner != badge && !is_admin(badge) => Err(PKG_E_DENIED),
                Some(_) => {
                    self.cancel(a);
                    Ok((0, 0))
                }
            },
            PKG_OP_JOB_LIST => self.job_list(badge, a, caps[0]),
            _ => self
                .question(op, a, caps[0])
                .and_then(|text| write_page(&mut self.io, caps[0], &text, self.revision, b)),
        };
        // What was taken over stays, the rest was for this request only.
        self.drop_caps(if kept && reply.is_ok() { &caps[1..] } else { &caps });
        self.turn();
        Some(answer(tag, reply))
    }

    /// An answer that is due now.
    pub fn take_ready(&mut self) -> Option<(W, Answer)> {
        self.ready.pop()
    }

    /// The worker rang: the job is over, or further than it was.
    pub fn on_worker(&mut self) {
        let before = self.jobs.running().map(|job| job.id);
        self.turn();
        if let Some(job) = self.jobs.running().filter(|job| Some(job.id) == before) {
            job.seq += 1;
            self.wake();
        }
    }

    /// `srv-keys` says that the trust changed: looks at all signatures anew.
    pub fn on_keys_event(&mut self) {
        if self.closed != PKG_OK {
            return;
        }
        let waits = |j: &jobs::Job| j.owner == NOBODY && j.state == PKG_STATE_QUEUED;
        if !self.jobs.iter().any(waits) {
            let _ = self.jobs.add(NOBODY, Work::Audit, VOID_CAP);
        }
        self.turn();
    }

    /// A client's last session is gone, and with it what was only for it: the
    /// open transaction, the subscription, the jobs that change nothing.
    pub fn disconnected(&mut self, badge: u64) {
        self.txns.retain(|t| t.owner != badge);
        self.waiters.retain(|w| w.badge != badge);
        self.doors.iter_mut().filter(|d| d.badge == badge).for_each(|d| d.left = true);
        if let Some(at) = self.watchers.iter().position(|w| w.badge == badge) {
            let watcher = self.watchers.remove(at);
            self.io.drop_cap(watcher.cap);
        }
        let idle: Vec<u64> =
            self.jobs.iter().filter(|j| j.owner == badge && !changes(j.kind) && !j.over()).map(|j| j.id).collect();
        idle.into_iter().for_each(|job| self.cancel(job));
        self.turn();
    }

    // -- jobs ----------------------------------------------------------------

    fn add_job(&mut self, badge: u64, work: Work, fs: u64) -> Reply {
        self.jobs.add(badge, work, fs).map(|job| (job, 0))
    }

    /// Takes what the worker has finished and gives it the next order.
    fn turn(&mut self) {
        while let Some(outcome) = self.lane.finished() {
            self.finish(outcome);
        }
        while let Some(order) = self.jobs.next_order() {
            let job = order.job;
            self.progress.begin(job);
            self.lane.start(order);
            self.tell(event_word(PKG_EVENT_JOB, job));
            // A lane without a thread has done it already.
            while let Some(outcome) = self.lane.finished() {
                self.finish(outcome);
            }
        }
        self.wake();
        let jobs = &self.jobs;
        for door in self.doors.extract_if(.., |d| d.left && !jobs.need_fs(d.cap)) {
            self.io.drop_cap(door.cap);
        }
    }

    fn finish(&mut self, outcome: Outcome) {
        if outcome.state.is_some() || outcome.sources.is_some() {
            if let Some(state) = outcome.state {
                self.store.adopt(state);
            }
            if let Some(sources) = outcome.sources {
                self.sources = sources;
            }
            self.revision = self.revision.wrapping_add(1).max(1);
        }
        if outcome.job == OPENING {
            self.closed = if outcome.result.is_ok() { PKG_OK } else { PKG_E_BAD_STORE };
            self.tell(event_word(PKG_EVENT_STORE, 0));
            return;
        }
        let Some(job) = self.jobs.get_mut(outcome.job) else { return };
        let mut events = Vec::new();
        match outcome.result {
            Ok(done) => {
                job.end(PKG_STATE_DONE, PKG_OK);
                job.value = done.value;
                job.text = done.text;
                events = done.events;
            }
            Err(StoreError::Cancelled) => job.end(PKG_STATE_CANCELLED, PKG_E_CANCELLED),
            Err(e) => {
                job.end(PKG_STATE_FAILED, store_status(&e));
                job.text = format!("{e}\n");
            }
        }
        events.push(event_word(PKG_EVENT_JOB, outcome.job));
        events.into_iter().for_each(|event| self.tell(event));
        self.wake();
        self.jobs.ended(outcome.job);
    }

    fn cancel(&mut self, id: u64) {
        let Some(job) = self.jobs.get_mut(id) else { return };
        match job.state {
            PKG_STATE_QUEUED => {
                job.end(PKG_STATE_CANCELLED, PKG_E_CANCELLED);
                self.tell(event_word(PKG_EVENT_JOB, id));
                self.wake();
                self.jobs.ended(id);
            }
            PKG_STATE_RUNNING => self.progress.cancel(id),
            _ => {}
        }
    }

    fn job_status(&mut self, badge: u64, id: u64, out: u64) -> Reply {
        let job = self.jobs.get(id).ok_or(PKG_E_NOT_FOUND)?;
        let mut page = [0; JobInfo::LEN];
        job.info(badge, &self.progress).encode_into(&mut page).ok_or(PKG_E_BAD_FRAME)?;
        self.io.write_frame(out, &page).map_err(|()| PKG_E_BAD_FRAME)?;
        Ok((0, 0))
    }

    fn job_list(&mut self, badge: u64, after: u64, out: u64) -> Reply {
        let mut page = Vec::new();
        for job in self.jobs.iter().filter(|j| j.id > after).take(PKG_JOBS_PER_PAGE) {
            let mut record = [0; JobInfo::LEN];
            job.info(badge, &self.progress).encode_into(&mut record).ok_or(PKG_E_BAD_FRAME)?;
            page.extend_from_slice(&record);
        }
        self.io.write_frame(out, &page).map_err(|()| PKG_E_BAD_FRAME)?;
        Ok(((page.len() / JobInfo::LEN) as u64, 0))
    }

    /// What JOB_WAIT answers, unless there is nothing new yet.
    fn wait_reply(&self, job: u64, seen: u64) -> Option<Reply> {
        match self.jobs.get(job) {
            None => Some(Err(PKG_E_NOT_FOUND)),
            Some(job) if job.over() || job.seq != seen => Some(Ok((job.seq, job.state))),
            Some(_) => None,
        }
    }

    fn wake(&mut self) {
        for waiter in core::mem::take(&mut self.waiters) {
            match self.wait_reply(waiter.job, waiter.seen) {
                Some(reply) => self.ready.push((waiter.to, answer(waiter.tag, reply))),
                None => self.waiters.push(waiter),
            }
        }
    }

    // -- what a client brings --------------------------------------------------

    fn attach_fs(&mut self, badge: u64, cap: u64) -> Reply {
        if cap == VOID_CAP || !self.io.is_fs(cap) {
            return Err(PKG_E_BAD_FRAME);
        }
        self.doors.iter_mut().filter(|d| d.badge == badge).for_each(|d| d.left = true);
        self.doors.push(FsDoor { badge, cap, left: false });
        Ok((0, 0))
    }

    fn fs_of(&self, badge: u64) -> Result<u64, u64> {
        self.doors.iter().find(|d| d.badge == badge && !d.left).map(|d| d.cap).ok_or(PKG_E_NO_FS)
    }

    fn watch(&mut self, badge: u64, custom_word: u64, cap: u64) -> Reply {
        if cap == VOID_CAP {
            return Err(PKG_E_BAD_FRAME);
        }
        if let Some(at) = self.watchers.iter().position(|w| w.badge == badge) {
            let old = self.watchers.remove(at);
            self.io.drop_cap(old.cap);
        }
        if self.watchers.len() >= MAX_WATCHERS {
            return Err(PKG_E_FULL);
        }
        self.watchers.push(Watcher { badge, cap, custom_word });
        Ok((0, 0))
    }

    fn tell(&mut self, event: u64) {
        let io = &mut self.io;
        self.watchers.retain(|w| {
            let word = if w.custom_word != 0 { w.custom_word } else { event };
            let alive = io.send_word(w.cap, word) != Sent::Dead;
            if !alive {
                io.drop_cap(w.cap);
            }
            alive
        });
    }

    fn drop_caps(&mut self, caps: &[u64]) {
        for cap in caps.iter().filter(|cap| **cap != VOID_CAP) {
            self.io.drop_cap(*cap);
        }
    }

    // -- transactions ----------------------------------------------------------

    fn txn_begin(&mut self, badge: u64, flags: u64) -> Reply {
        if !is_admin(badge) {
            if flags & PKG_TXN_FLAG_TEST == 0 {
                return Err(PKG_E_DENIED);
            }
            if self.txns.iter().filter(|t| !is_admin(t.owner)).count() >= MAX_TEST_TXNS {
                return Err(PKG_E_FULL);
            }
        }
        if self.txns.iter().any(|t| t.owner == badge) {
            return Err(PKG_E_TXN_BUSY);
        }
        let id = self.next_txn;
        self.next_txn += 1;
        self.txns.push(Txn { id, owner: badge, flags, steps: Vec::new() });
        Ok((id, 0))
    }

    fn txn_at(&self, badge: u64, id: u64) -> Result<usize, u64> {
        self.txns.iter().position(|t| t.owner == badge && t.id == id).ok_or(PKG_E_NO_TXN)
    }

    fn take_txn(&mut self, badge: u64, id: u64) -> Result<Txn, u64> {
        self.txn_at(badge, id).map(|at| self.txns.remove(at))
    }

    fn txn_step(&mut self, badge: u64, id: u64, step: Step) -> Reply {
        let at = self.txn_at(badge, id)?;
        let steps = &mut self.txns[at].steps;
        if steps.len() >= MAX_STEPS {
            return Err(PKG_E_FULL);
        }
        steps.push(step);
        Ok((steps.len() as u64, 0))
    }

    /// A transaction that finds no room in the queue is not lost.
    fn txn_commit(&mut self, badge: u64, id: u64) -> Reply {
        let at = self.txn_at(badge, id)?;
        let txn = &self.txns[at];
        let installs = txn.steps.iter().any(|s| matches!(s, Step::Install(_)));
        let test = txn.flags & PKG_TXN_FLAG_TEST != 0;
        let fs = if installs { self.fs_of(badge)? } else { VOID_CAP };
        self.jobs.room(badge, !test)?;
        let txn = self.txns.remove(at);
        let options = TxnOptions {
            dry_run: test,
            install: InstallOptions {
                installed_by: format!("pid:{}", badge & 0xFFFF_FFFF_FFFF),
                write_compat_mf: txn.flags & PKG_TXN_FLAG_NO_COMPAT_MF == 0,
                allow_dev_signed: txn.flags & PKG_TXN_FLAG_ALLOW_DEV != 0,
                ..InstallOptions::default()
            },
        };
        self.add_job(badge, Work::Txn { steps: txn.steps, options }, fs)
    }

    fn set_source(&mut self, badge: u64, handle: u64, cap: u64) -> Reply {
        let fs = self.fs_of(badge)?;
        let query = self.read_query(cap)?;
        let (url, key) = query.split_once('\n').ok_or(PKG_E_BAD_FRAME)?;
        let key = hex_decode_32_lower(key).ok_or(PKG_E_BAD_FRAME)?;
        self.add_job(badge, Work::SetSource { handle, url: url.into(), key }, fs)
    }

    // -- questions -------------------------------------------------------------

    fn read_query(&mut self, cap: u64) -> Result<String, u64> {
        if cap == VOID_CAP {
            return Err(PKG_E_BAD_FRAME);
        }
        let mut page = [0; PKG_FRAME_SIZE];
        let n = self.io.read_frame(cap, &mut page).map_err(|()| PKG_E_BAD_FRAME)?;
        let text = decode_query_frame(&page[..n]).ok_or(PKG_E_BAD_FRAME)?;
        core::str::from_utf8(text).map(String::from).map_err(|_| PKG_E_BAD_FRAME)
    }

    fn verify(&mut self, badge: u64, cap: u64) -> Reply {
        let name = if cap == VOID_CAP { None } else { Some(self.read_query(cap)?) };
        if name.as_deref().is_some_and(|name| self.store.info(name).is_none()) {
            return Err(PKG_E_NOT_FOUND);
        }
        self.add_job(badge, Work::Verify(name), VOID_CAP)
    }

    fn question(&mut self, op: u64, a: u64, cap: u64) -> Result<String, u64> {
        match op {
            PKG_OP_LIST if a == 0 => return Ok(lines(self.store.list_active().into_iter().map(list_line))),
            PKG_OP_LIST => return Ok(lines(self.store.list_store().into_iter().map(list_line))),
            PKG_OP_GENERATIONS => return self.generations(),
            PKG_OP_SOURCES => return Ok(lines(self.sources.iter().map(source_line))),
            PKG_OP_INDEX => {
                let key = self.read_query(cap)?;
                let source = self.sources.iter().find(|s| hex_encode(&s.key) == key).ok_or(PKG_E_NOT_FOUND)?;
                return Ok(String::from(&*source.body));
            }
            PKG_OP_INFO | PKG_OP_FILES | PKG_OP_OWNER | PKG_OP_PROVIDES | PKG_OP_REQUIRES | PKG_OP_WHATREQUIRES
            | PKG_OP_RECEIPT | PKG_OP_PREPARE_RUN => {}
            _ => return Err(PKG_E_BAD_OPCODE),
        }
        let query = self.read_query(cap)?;
        let store = &self.store;
        let status = |e: StoreError| store_status(&e);
        Ok(match op {
            PKG_OP_INFO => info_text(store.info(&query).ok_or(PKG_E_NOT_FOUND)?),
            PKG_OP_FILES => lines(store.query_files(&query).map_err(status)?.iter().map(|f| {
                format!("{}\t{}\t{}", f.rel_path, hex_encode(&f.sha256[..8]), f.forks.join(","))
            })),
            PKG_OP_OWNER => {
                let owner = store.query_owner(&query).map_err(status)?.ok_or(PKG_E_NOT_FOUND)?;
                store.info(&owner.store_id).map(list_line).ok_or(PKG_E_NOT_FOUND)? + "\n"
            }
            PKG_OP_PROVIDES => lines(store.query_provides(&query).iter().map(|p| {
                let active = if p.active { "active" } else { "-" };
                format!("{}\t{}\t{}\t{active}", p.store_id, p.name, p.capability)
            })),
            PKG_OP_REQUIRES => lines(
                store
                    .query_requires(&query)
                    .map_err(status)?
                    .iter()
                    .map(|r| format!("{}\t{}", r.soname_or_dep, r.resolved_store_id)),
            ),
            PKG_OP_WHATREQUIRES => lines(store.query_whatrequires(&query).iter()),
            PKG_OP_RECEIPT => {
                let r = store.receipt(&query).map_err(status)?;
                format!(
                    "store_id={}\nverdict={}\nvia_dev={}\nepoch={}\ninstalled_at_ns={}\ninstalled_by={}\n\
                     signer={}\nchain_len={}\n",
                    r.store_id,
                    r.verdict.as_str(),
                    r.via_dev,
                    r.verified_epoch,
                    r.installed_at_ns,
                    plain(&r.installed_by),
                    hex_encode(&r.signer_key_id),
                    r.cert_chain_ids.len(),
                )
            }
            _ => self.prepare_run(&query)?,
        })
    }

    fn generations(&self) -> Result<String, u64> {
        let current = self.store.state().current_generation;
        let all = self.store.generations().map_err(|e| store_status(&e))?;
        Ok(lines(all.iter().map(|g| {
            let mark = if g.generation == current { "current" } else { "-" };
            format!("{}\t{}\t{}\t{mark}\t{}", g.generation, g.created_at_ns, g.active_apps.len(), plain(&g.note))
        })))
    }

    fn prepare_run(&mut self, query: &str) -> Result<String, u64> {
        // Asked again afterwards: the worker does not wait for this.
        let moving = |s: &mut Self| s.jobs.running().is_some() && s.progress.now().0.moves_apps();
        if moving(self) {
            return Err(PKG_E_BUSY);
        }
        let (app, exe) = query.split_once('/').map_or((query, None), |(app, exe)| (app, Some(exe)));
        let now = self.io.now_ns();
        let spec = self.store.prepare_launch(app, exe, Vec::new(), Vec::new(), String::new(), now);
        if moving(self) {
            return Err(PKG_E_BUSY);
        }
        let spec = spec.map_err(|e| store_status(&e))?;
        let libs = if spec.has_pinned_libs { spec.lib_dir.as_str() } else { "" };
        Ok(format!("{}\n{}\n{libs}", spec.store_id, spec.bin_path))
    }
}

/// One page of `text`, as the protocol has it: see "Texts" there.
fn write_page(io: &mut impl ServerIo, cap: u64, text: &str, revision: u32, at: u64) -> Reply {
    if at != 0 && (at >> 32) as u32 != revision {
        return Err(PKG_E_STALE);
    }
    if cap == VOID_CAP {
        return Err(PKG_E_BAD_FRAME);
    }
    let rest = text.as_bytes().get(at as u32 as usize..).ok_or(PKG_E_BAD_FRAME)?;
    let bytes = rest.len().min(PKG_FRAME_MAX_PAYLOAD);
    let mut page = [0; PKG_FRAME_SIZE];
    let used = encode_query_frame(&rest[..bytes], &mut page).ok_or(PKG_E_BAD_FRAME)?;
    io.write_frame(cap, &page[..used]).map_err(|()| PKG_E_BAD_FRAME)?;
    Ok((bytes as u64, u64::from(revision) << 32 | text.len() as u64))
}

fn list_line(rec: &StoreRecord) -> String {
    format!("{}\t{}\t{}\t{}", rec.name, rec.version, rec.kind.as_str(), rec.store_id)
}

fn source_line(s: &Source) -> String {
    let words = [hex_encode(&s.key), s.serial.to_string(), s.time.to_string(), s.seen_ns.to_string()];
    let rest = [s.packages.to_string(), s.url.clone(), plain(&s.name), plain(&s.about)];
    words.into_iter().chain(rest).collect::<Vec<_>>().join("\t")
}

fn info_text(rec: &StoreRecord) -> String {
    let mut out = format!(
        "store_id={}\nname={}\nversion={}\nkind={}\ndescription={}\ndigest={}\n",
        rec.store_id,
        rec.name,
        rec.version,
        rec.kind.as_str(),
        plain(&rec.description),
        hex_encode(&rec.package_digest),
    );
    if let Some(desktop) = &rec.desktop {
        out.push_str(&format!(
            "title={}\ncategory={}\n",
            plain(&desktop.display_name),
            plain(&desktop.category)
        ));
    }
    out
}

fn store_status(err: &StoreError) -> u64 {
    match err {
        StoreError::NotFound(_) | StoreError::GenerationNotFound(_) => PKG_E_NOT_FOUND,
        StoreError::Format(_) => PKG_E_BAD_ARCHIVE,
        StoreError::Trust(TrustError::Revoked) | StoreError::Revoked(_) => PKG_E_REVOKED,
        StoreError::Trust(_) => PKG_E_BAD_SIG,
        StoreError::MissingDependency(_)
        | StoreError::MissingLibraryPin { .. }
        | StoreError::UndeclaredNeeded { .. } => PKG_E_MISSING_DEP,
        StoreError::ForbiddenPath(_) => PKG_E_FORBIDDEN_PATH,
        StoreError::DevModeRequired => PKG_E_DEV_REQUIRED,
        StoreError::Conflict(_) => PKG_E_CONFLICT,
        StoreError::PinMismatch { .. } | StoreError::CorruptState(_) => PKG_E_BAD_ARCHIVE,
        StoreError::Fs(_) | StoreError::LaunchFailed(_) => PKG_E_IO,
        StoreError::Needed { .. } => PKG_E_NEEDED,
        StoreError::Cancelled => PKG_E_CANCELLED,
    }
}

#[cfg(test)]
mod tests;
