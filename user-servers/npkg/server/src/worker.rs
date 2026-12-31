//! The half of `srv-pkg` that changes `/apps` and does whatever takes long.
//!
//! It runs on a thread of its own, one order at a time, with its own engine and
//! its own connections. The front learns of its progress from [`Progress`] and
//! gets the new state back with the [`Outcome`].

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::Cell;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};

use npkg_format::FormatError;
use npkg_format::index::INDEX_MAX;
use npkg_format::receipt::InstallReceipt;
use npkg_store::{
    AuditState, FsError, Monitor, Phase, PkgFs, Source, StoreEngine, StoreError, StoreState, TxnAction, TxnOptions,
};
use npkg_trust::TrustOracle;
use pkgabi::*;

/// The archives of one transaction: they lie in the server's memory together.
pub const ARCHIVES_MAX: u64 = 256 << 20;

#[derive(Debug)]
pub enum Step {
    /// An archive, by the client's file handle.
    Install(u64),
    Remove(String),
}

#[derive(Debug)]
pub enum Work {
    Txn { steps: Vec<Step>, options: TxnOptions },
    Rollback(u64),
    Gc(usize),
    Verify(Option<String>),
    Audit,
    /// An archive, by the client's file handle.
    Inspect(u64),
    /// An index, by the client's file handle: where it is from and whose it is.
    SetSource { handle: u64, url: String, key: [u8; 32] },
    RemoveSource([u8; 32]),
}

impl Work {
    pub const fn kind(&self) -> u64 {
        match self {
            Self::Txn { options, .. } if options.dry_run => PKG_KIND_TEST,
            Self::Txn { .. } => PKG_KIND_TXN,
            Self::Rollback(_) => PKG_KIND_ROLLBACK,
            Self::Gc(_) => PKG_KIND_GC,
            Self::Verify(_) => PKG_KIND_VERIFY,
            Self::Audit => PKG_KIND_AUDIT,
            Self::Inspect(_) => PKG_KIND_INSPECT,
            Self::SetSource { .. } | Self::RemoveSource(_) => PKG_KIND_SOURCE,
        }
    }
}

#[derive(Debug)]
pub struct Order {
    pub job: u64,
    pub work: Work,
    /// The sender of the client's FS session, for the handles in `work`. The
    /// front keeps it until the outcome is there.
    pub fs: u64,
}

/// What a job that went well has to say.
#[derive(Debug, Default)]
pub struct Done {
    pub value: u64,
    pub text: String,
    /// Words for the watchers.
    pub events: Vec<u64>,
}

#[derive(Debug)]
pub struct Outcome {
    pub job: u64,
    pub result: Result<Done, StoreError>,
    /// The state after a job that may have changed it, done or not.
    pub state: Option<StoreState>,
    /// The repositories, after a job about them.
    pub sources: Option<Vec<Source>>,
}

/// No job has this number: the outcome of opening the store.
pub(crate) const OPENING: u64 = 0;

impl Outcome {
    /// The first thing the front hears of the worker.
    pub fn opened(state: Result<(StoreState, Vec<Source>), StoreError>) -> Self {
        match state {
            Ok((state, sources)) => {
                Self { job: OPENING, result: Ok(Done::default()), state: Some(state), sources: Some(sources) }
            }
            Err(e) => Self { job: OPENING, result: Err(e), state: None, sources: None },
        }
    }
}

/// Where the running job is. The worker writes it, the front reads it and
/// leaves the wish to stop.
#[derive(Default)]
pub struct Progress {
    job: AtomicU64,
    cancel: AtomicU64,
    phase: AtomicU8,
    done: AtomicU64,
    total: AtomicU64,
}

impl Progress {
    /// Before the order goes out: nothing of the job before is left to see.
    pub(crate) fn begin(&self, job: u64) {
        self.at(Phase::Idle, 0, 0);
        self.job.store(job, Relaxed);
    }

    /// The wish names its job, so one that comes late stops nobody else.
    pub(crate) fn cancel(&self, job: u64) {
        self.cancel.store(job, Relaxed);
    }

    pub(crate) fn now(&self) -> (Phase, u64, u64) {
        (Phase::from_u8(self.phase.load(Relaxed)), self.done.load(Relaxed), self.total.load(Relaxed))
    }

    fn cancelled(&self) -> bool {
        let job = self.job.load(Relaxed);
        job != 0 && self.cancel.load(Relaxed) == job
    }

    pub(crate) fn at(&self, phase: Phase, done: u64, total: u64) {
        self.phase.store(phase as u8, Relaxed);
        self.done.store(done, Relaxed);
        self.total.store(total, Relaxed);
    }
}

/// Rings the front when there is something new to show: a phase, or another
/// 64th of one.
struct Reporter {
    progress: Arc<Progress>,
    ring: fn(),
    shown: Cell<(Phase, u64)>,
}

impl Monitor for Reporter {
    fn at(&self, phase: Phase, done: u64, total: u64) {
        self.progress.at(phase, done, total);
        let now = (phase, done.saturating_mul(64).checked_div(total).unwrap_or(0));
        if self.shown.replace(now) != now {
            (self.ring)();
        }
    }

    fn cancelled(&self) -> bool {
        self.progress.cancelled()
    }
}

/// What the worker needs of the system beside the engine's two connections.
pub trait WorkerIo {
    /// The size of the file `handle` in the session behind the sender `fs`.
    fn client_file_size(&mut self, fs: u64, handle: u64) -> Result<u64, FsError>;
    /// Reads that file, `max` bytes at most. `step` hears how much is behind
    /// and answers whether to go on.
    fn read_client_file(
        &mut self,
        fs: u64,
        handle: u64,
        max: u64,
        step: &mut dyn FnMut(u64) -> bool,
    ) -> Result<Vec<u8>, FsError>;
    fn now_ns(&self) -> Option<u64>;
}

pub struct Worker<F: PkgFs, T: TrustOracle, IO: WorkerIo> {
    engine: StoreEngine<F, T>,
    io: IO,
    reporter: Reporter,
}

impl<F: PkgFs, T: TrustOracle, IO: WorkerIo> Worker<F, T, IO> {
    /// `ring` wakes the front.
    pub fn new(mut engine: StoreEngine<F, T>, io: IO, progress: Arc<Progress>, ring: fn()) -> Self {
        let reporter = |progress| Reporter { progress, ring, shown: Cell::default() };
        engine.set_monitor(Box::new(reporter(progress.clone())));
        Self { engine, io, reporter: reporter(progress) }
    }

    pub fn run(&mut self, order: Order) -> Outcome {
        let kind = order.work.kind();
        let result = self.work(order.work, order.fs);
        if kind == PKG_KIND_SOURCE {
            return self.with_sources(order.job, result);
        }
        let state = changes(kind).then(|| self.engine.state().clone());
        Outcome { job: order.job, result, state, sources: None }
    }

    fn with_sources(&mut self, job: u64, result: Result<Done, StoreError>) -> Outcome {
        let sources = result.is_ok().then(|| self.engine.sources()).transpose().map(|s| s.map(|(list, _)| list));
        let result = result.and_then(|mut done| {
            let count = sources.as_ref().map_err(Clone::clone)?.as_ref().map_or(0, Vec::len) as u64;
            done.value = count;
            done.events.push(event_word(PKG_EVENT_SOURCES, count));
            Ok(done)
        });
        Outcome { job, result, state: None, sources: sources.unwrap_or(None) }
    }

    fn work(&mut self, work: Work, fs: u64) -> Result<Done, StoreError> {
        let now = self.io.now_ns();
        match work {
            Work::Txn { steps, options } => self.txn(steps, options, fs),
            Work::Rollback(target) => {
                let generation = self.engine.rollback(target, now)?;
                let events = Vec::from([event_word(PKG_EVENT_ROLLED_BACK, generation)]);
                Ok(Done { value: generation, events, ..Done::default() })
            }
            Work::Gc(keep) => {
                let removed = self.engine.gc(keep)?.removed_store_ids;
                Ok(Done {
                    value: removed.len() as u64,
                    text: lines(removed.iter()),
                    events: Vec::from([event_word(PKG_EVENT_GC, removed.len() as u64)]),
                })
            }
            Work::Verify(name) => {
                let failures = self.engine.verify(name.as_deref())?.failures;
                Ok(Done { value: failures.len() as u64, text: lines(failures.iter()), ..Done::default() })
            }
            Work::Audit => {
                let report = self.engine.audit(now)?;
                let count = |states: &[AuditState]| {
                    report.entries.iter().filter(|e| states.contains(&e.state)).count() as u64
                };
                let revoked = count(&[AuditState::Revoked]);
                Ok(Done {
                    value: count(&[AuditState::Revoked, AuditState::Tampered, AuditState::Expired]),
                    text: lines(
                        report.entries.iter().map(|e| format!("{}\t{}\t{}", e.state.as_str(), e.store_id, e.detail)),
                    ),
                    events: (revoked > 0).then(|| event_word(PKG_EVENT_REVOKED, revoked)).into_iter().collect(),
                })
            }
            Work::Inspect(handle) => {
                let bytes = self.read(fs, &[handle])?.pop().unwrap_or_default();
                let info = self.engine.inspect(&bytes, now)?;
                let missing: Vec<&str> = info.missing_pins.iter().map(|(name, _)| name.as_str()).collect();
                let grants = info.executables.iter().fold(0, |all, e| all | e.rights_mask);
                let text = format!(
                    "store_id={}\nname={}\nversion={}\nkind={}\ndescription={}\nvia_dev={}\nepoch={}\n\
                     grants={grants:#x}\nmissing={}\n",
                    info.store_id,
                    info.name,
                    info.version,
                    info.kind.as_str(),
                    plain(&info.description),
                    info.via_dev,
                    info.verified_epoch,
                    missing.join(","),
                );
                Ok(Done { value: u64::from(info.via_dev), text, ..Done::default() })
            }
            Work::SetSource { handle, url, key } => {
                if self.io.client_file_size(fs, handle)? > INDEX_MAX as u64 {
                    return Err(FormatError::TooLarge.into());
                }
                let index = self.read(fs, &[handle])?.pop().unwrap_or_default();
                self.engine.set_source(&url, &key, &index, now.unwrap_or(0))?;
                Ok(Done::default())
            }
            Work::RemoveSource(key) => self.engine.remove_source(&key).map(|()| Done::default()),
        }
    }

    fn txn(&mut self, steps: Vec<Step>, mut options: TxnOptions, fs: u64) -> Result<Done, StoreError> {
        let handles: Vec<u64> =
            steps.iter().filter_map(|s| if let Step::Install(handle) = s { Some(*handle) } else { None }).collect();
        let mut archives = self.read(fs, &handles)?.into_iter();
        let actions: Vec<TxnAction> = steps
            .into_iter()
            .filter_map(|step| match step {
                Step::Install(_) => archives.next().map(TxnAction::Install),
                Step::Remove(name) => Some(TxnAction::Remove(name)),
            })
            .collect();
        options.install.now_ns = self.io.now_ns();
        let report = self.engine.execute_txn(&actions, &options)?;

        let installed = |r: &InstallReceipt| {
            let grants = r.executables.iter().fold(0, |all, e| all | e.rights_mask);
            format!("+\t{}\t{}\t{grants:#x}", r.name, r.version)
        };
        let gone = report.removed.iter().map(|name| format!("-\t{name}"));
        let mut done = Done {
            value: report.generation.unwrap_or(0),
            text: lines(report.installed.iter().map(installed).chain(gone)),
            events: Vec::new(),
        };
        if !report.dry_run {
            for (some, event) in
                [(!report.installed.is_empty(), PKG_EVENT_INSTALLED), (!report.removed.is_empty(), PKG_EVENT_REMOVED)]
            {
                if some {
                    done.events.push(event_word(event, done.value));
                }
            }
        }
        Ok(done)
    }

    fn read(&mut self, fs: u64, handles: &[u64]) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut total = 0u64;
        for handle in handles {
            total = total.saturating_add(self.io.client_file_size(fs, *handle)?);
        }
        if total > ARCHIVES_MAX {
            return Err(FormatError::TooLarge.into());
        }
        let reporter = &self.reporter;
        let mut behind = 0;
        handles
            .iter()
            .map(|handle| {
                let mut step = |read| {
                    reporter.at(Phase::Read, behind + read, total);
                    !reporter.cancelled()
                };
                if !step(0) {
                    return Err(StoreError::Cancelled);
                }
                match self.io.read_client_file(fs, *handle, ARCHIVES_MAX - behind, &mut step) {
                    Ok(bytes) => {
                        behind += bytes.len() as u64;
                        Ok(bytes)
                    }
                    Err(_) if reporter.cancelled() => Err(StoreError::Cancelled),
                    Err(e) => Err(e.into()),
                }
            })
            .collect()
    }
}

pub(crate) const fn changes(kind: u64) -> bool {
    matches!(kind, PKG_KIND_TXN | PKG_KIND_ROLLBACK | PKG_KIND_GC | PKG_KIND_SOURCE)
}

/// The items as lines of text.
pub(crate) fn lines<S: AsRef<str>>(items: impl Iterator<Item = S>) -> String {
    let mut out = String::new();
    for item in items {
        out.push_str(item.as_ref());
        out.push('\n');
    }
    out
}

/// Text written by people, on one line.
pub(crate) fn plain(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}
