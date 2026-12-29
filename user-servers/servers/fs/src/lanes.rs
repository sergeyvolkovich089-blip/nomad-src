//! The media data plane off the front thread (2026-12-10).
//!
//! One thread (the front) owns the VFS: sessions, handles, the
//! namespace, watches, windows and every kernel effect. A disk round
//! trip there stalled every client, including those of RAM and boot
//! files, for as long as a USB transfer took. Now the front resolves a
//! data request (the handle, the rights, the memory it reads into or
//! writes from) and hands the byte transfer to the worker of the medium
//! that holds the file: a [`Job`] over the volume's shared engine
//! ([`crate::shared`]). The reply is deferred; the worker's [`Done`]
//! comes back through [`Lanes::take`] and the front finishes the reply.
//!
//! What runs on a worker is only [`Job::run`]: engine reads and writes
//! into memory the front mapped and keeps mapped until the job is done.
//! Workers never touch the VFS, the kernel seam or a client's caps.
//!
//! Each lane has a second thread, the flusher: it makes the lane's volumes
//! durable in time ([`look`]) and runs the jobs that flush ([`Job::flushes`]).
//! While it waits for the disk, the worker goes on with the jobs that need
//! no disk and sets the others aside ([`Lane`]).
//!
//! Order: the front never runs a second request of a client while the
//! first's reply is pending (the ring client waits for each reply), so a
//! client's own requests stay ordered, whatever a lane sets aside. A
//! batch's journal group waits for the lane to drain before it opens
//! (`FsServer::quiesce`), so no worker write lands inside it; a fence that
//! meets a group waits for its end.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::backend::{FsError, NodeId};
use crate::shared::BackendCell;
use crate::sync::Lock;

/// The largest piece one window fill reads under the engine's lock: the
/// front's own metadata calls on the same volume wait at most this long.
pub const FILL_CHUNK: usize = 256 * 1024;

/// What a job moves.
pub enum Work {
    /// Read into `[dst, dst + len)`. `fill` reads until `len` bytes or
    /// the end of the file, in [`FILL_CHUNK`] pieces (a window or a
    /// page image); otherwise one engine read (READ's count semantics).
    Read { dst: *mut u8, len: usize, fill: bool },
    /// Write `[src, src + len)`.
    Write { src: *const u8, len: usize, now_ms: u64 },
    /// APPEND (v10): the offset is resolved UNDER the lane's own
    /// serialization — the worker stats the file's end and writes
    /// there, so two sessions appending one log interleave instead of
    /// racing the sizes they each cached. Answers (written, new_end)
    /// through [`Done::result1`].
    Append { src: *const u8, len: usize, now_ms: u64 },
    /// COPY: up to [`fs::FS_COPY_MAX`] bytes of `node` in `from`, at the
    /// job's offset in both files. It runs on the lane of the disk it
    /// writes to; the two volumes are never locked together.
    Copy { from: BackendCell, node: NodeId, now_ms: u64 },
    /// FSYNC of the whole volume.
    Fence,
}

impl Work {
    /// It changes the volume.
    fn changes(&self) -> bool {
        matches!(self, Self::Write { .. } | Self::Append { .. } | Self::Copy { .. })
    }
}

/// One byte transfer of one file.
pub struct Job {
    pub id: u64,
    /// The worker that runs it (the medium's connection slot).
    pub lane: usize,
    pub cell: BackendCell,
    pub node: NodeId,
    pub offset: u64,
    pub work: Work,
    /// Bytes a `fill` or a copy moved before a flush got in its way.
    moved: usize,
    /// Tries in a row that a flush cut short.
    cut: u32,
    /// The disk knows that it waits ([`crate::disk::Disk::wait`]).
    waits: bool,
    /// A copy between two pieces: nothing keeps it, it only lets the others
    /// have a turn.
    between: bool,
}

/// Tries a flush may cut short; the next one holds the volume and waits. A
/// disk so slow that a piece never fits between two flushes still gets read.
const CUTS_MAX: u32 = 4;

// SAFETY: the pointers name memory the front mapped for this job and
// unmaps only after the job's `Done` came back; the engine itself is
// behind its lock.
unsafe impl Send for Job {}

/// A finished job: its id, the count moved (or the FS status) and
/// the second answer word (APPEND's new end; `0` elsewhere).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub id: u64,
    pub result: Result<u32, u64>,
    /// APPEND: the file's end after the write.
    pub result1: u64,
}

impl Job {
    pub fn new(id: u64, lane: usize, cell: BackendCell, node: NodeId, offset: u64, work: Work) -> Self {
        Self { id, lane, cell, node, offset, work, moved: 0, cut: 0, waits: false, between: false }
    }

    /// One engine read, as [`Self::attempt`].
    fn read(&mut self, offset: u64, out: &mut [u8]) -> Option<Result<u32, FsError>> {
        if self.cut >= CUTS_MAX {
            return Some(self.cell.lock().read(self.node, offset, out));
        }
        let read = self.cell.read_now(self.node, offset, out);
        self.cut += u32::from(read.is_none());
        read
    }

    /// COPY's transfer, as [`Self::attempt`], a piece a call. Bytes already
    /// copied stand: an error after them is the next call's.
    fn copy(&mut self, from: &BackendCell, node: NodeId, now_ms: u64) -> Option<Result<(u32, u64), u64>> {
        let ended = |moved: usize, e: FsError| Some(if moved == 0 { Err(e.status()) } else { Ok((moved as u32, 0)) });
        if self.cell.flushing() {
            return None;
        }
        let mut buf = alloc::vec![0u8; FILL_CHUNK];
        let at = self.offset + self.moved as u64;
        let read = if self.cut >= CUTS_MAX { Some(from.lock().read(node, at, &mut buf)) } else { from.read_now(node, at, &mut buf) };
        self.cut += u32::from(read.is_none());
        let n = match read? {
            Ok(n) => n as usize,
            Err(e) => return ended(self.moved, e),
        };
        let mut put = 0;
        while put < n {
            let at = self.offset + self.moved as u64;
            match self.cell.lock_idle()?.write(self.node, at, &buf[put..n], now_ms) {
                Ok(0) => return Some(Err(fs::FS_E_IO)),
                Ok(w) => {
                    put += w as usize;
                    self.moved += w as usize;
                }
                Err(e) => return ended(self.moved, e),
            }
        }
        self.cut = 0;
        if n < buf.len() || self.moved as u64 >= fs::FS_COPY_MAX {
            return Some(Ok((self.moved as u32, 0)));
        }
        self.between = true;
        None
    }

    /// The transfer. Each engine call takes the volume's lock for
    /// itself. Answers the count moved (or the FS status) and the
    /// second reply word (APPEND's new end; `0` elsewhere). `None`: the
    /// disk is flushing (a fence: a group is open) — the same call again
    /// later goes on from there.
    fn attempt(&mut self) -> Option<Result<(u32, u64), u64>> {
        let status = |e: FsError| e.status();
        if self.cell.writes_flush() && self.work.changes() {
            self.cell.courtesy();
        }
        match self.work {
            Work::Copy { ref from, node, now_ms } => {
                let from = from.clone();
                self.copy(&from, node, now_ms)
            }
            Work::Read { dst, len, fill } => {
                // SAFETY: `[dst, dst + len)` is mapped writable and
                // reserved for this job (the type's contract).
                let out = unsafe { core::slice::from_raw_parts_mut(dst, len) };
                if !fill {
                    return Some(self.read(self.offset, out)?.map(|n| (n, 0)).map_err(status));
                }
                while self.moved < len {
                    let end = len.min(self.moved + FILL_CHUNK);
                    match self.read(self.offset + self.moved as u64, &mut out[self.moved..end])? {
                        Ok(0) => break,
                        Ok(n) => {
                            self.moved += n as usize;
                            self.cut = 0;
                        }
                        Err(e) => return Some(Err(e.status())),
                    }
                }
                Some(u32::try_from(self.moved).map(|n| (n, 0)).map_err(|_| fs::FS_E_BOUNDS))
            }
            Work::Write { src, len, now_ms } => {
                // SAFETY: as above, readable.
                let data = unsafe { core::slice::from_raw_parts(src, len) };
                Some(self.cell.lock_idle()?.write(self.node, self.offset, data, now_ms).map(|n| (n, 0)).map_err(status))
            }
            Work::Append { src, len, now_ms } => {
                // SAFETY: as above, readable. The anchor: the file's
                // CURRENT end, resolved under the volume's lock, so two
                // appenders interleave instead of racing the sizes they
                // each cached.
                let data = unsafe { core::slice::from_raw_parts(src, len) };
                let mut engine = self.cell.lock_idle()?;
                let Some(end) = engine.stat_brief(self.node).map(|st| st.size) else { return Some(Err(fs::FS_E_IO)) };
                Some(engine.write(self.node, end, data, now_ms).map(|n| (n, end + u64::from(n))).map_err(status))
            }
            // The volume's fence, and what became of this file's writes.
            Work::Fence => match self.cell.fence() {
                Ok(true) => Some(self.cell.lock().lost(self.node).map(|()| (0, 0)).map_err(status)),
                Ok(false) => None,
                Err(e) => Some(Err(e.status())),
            },
        }
    }

    /// The whole job, however long the disk flushes.
    pub fn run(&mut self) -> Result<(u32, u64), u64> {
        loop {
            if let Some(result) = self.attempt() {
                return result;
            }
            if !core::mem::take(&mut self.between) {
                crate::sync::relax();
            }
        }
    }

    pub fn done(&mut self) -> Done {
        let result = self.run();
        self.as_done(result)
    }

    fn as_done(&self, result: Result<(u32, u64), u64>) -> Done {
        let (result, result1) = match result {
            Ok((n, r1)) => (Ok(n), r1),
            Err(e) => (Err(e), 0),
        };
        Done { id: self.id, result, result1 }
    }

    /// It flushes the disk, so it is the flusher's.
    pub fn flushes(&self) -> bool {
        match self.work {
            Work::Fence => true,
            Work::Read { .. } => false,
            _ => self.cell.writes_flush(),
        }
    }

    fn wait(&mut self, waits: bool) {
        // A job that flushes itself gives way to the others.
        if waits != self.waits && !self.flushes() {
            self.cell.wait(waits);
            self.waits = waits;
        }
    }
}

/// Jobs a lane keeps aside at most: past this it waits with them.
const ASIDE_MAX: usize = 64;

/// The jobs of one thread. One that would wait for a flush steps aside,
/// and the next one gets its turn.
#[derive(Default)]
pub struct Lane {
    aside: VecDeque<Job>,
}

impl Lane {
    /// Runs what can run: the jobs set aside, then `next`'s, until there
    /// are none. `finished` also hears whether the job left changes behind
    /// that the flusher must hear of, and whether they press. `true`: some
    /// jobs still wait — come back soon.
    pub fn run(&mut self, next: &mut dyn FnMut() -> Option<Job>, finished: &mut dyn FnMut(Option<bool>, Done)) -> bool {
        loop {
            let mut goes_on = false;
            for _ in 0..self.aside.len() {
                let Some(job) = self.aside.pop_front() else { break };
                if job.cell.flushing() {
                    self.aside.push_back(job);
                    continue;
                }
                goes_on |= self.turn(job, finished);
            }
            let Some(job) = (self.aside.len() < ASIDE_MAX).then(&mut *next).flatten() else {
                if goes_on {
                    continue;
                }
                return !self.aside.is_empty();
            };
            self.turn(job, finished);
        }
    }

    /// `true`: the job is set aside, though nothing keeps it.
    fn turn(&mut self, mut job: Job, finished: &mut dyn FnMut(Option<bool>, Done)) -> bool {
        match job.attempt() {
            Some(result) => {
                let done = job.as_done(result);
                let pressed = job.work.changes().then(|| job.cell.lock().pressed());
                job.wait(false);
                drop(job);
                finished(pressed, done);
                false
            }
            None => {
                let between = core::mem::take(&mut job.between);
                job.wait(!between);
                self.aside.push_back(job);
                between
            }
        }
    }
}

/// A changed volume is flushed once nothing changed for this long…
const QUIET_MS: u64 = 1000;
/// …and at the latest this long after the worker saw the first change. It
/// may see it a [`QUIET_MS`] late, asleep over another volume. НФТ-3 gives
/// five seconds: the rest is for the flush itself.
const OVERDUE_MS: u64 = 3000;
/// Old history is thinned once nobody changed the volume for this long.
const IDLE_MS: u64 = 10_000;
/// A volume that is never left alone is thinned all the same, once a pass has
/// been due for this long: a piece of it at a time, this far apart.
const LATE_MS: u64 = 3_600_000;
const LATE_GAP_MS: u64 = 1000;

/// What the log should hear of a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum News {
    /// It does not take its writes.
    Refused(FsError),
    /// So many changes left no earlier state behind: its history is damaged.
    Unkept(u64),
}

/// A volume whose changes a flusher makes durable: a program that wants more
/// asks for FSYNC, the others lose the last seconds at most.
pub struct Watched {
    cell: BackendCell,
    owed: Option<Owed>,
    /// The refusal was reported; the next one is the same story.
    refused: bool,
    /// Lost writes the log knows of, and states that were not kept.
    losses: u64,
    unkept: u64,
    /// Since when nobody has changed it, and the mark of what the thinning
    /// of its history did meanwhile.
    idle: Option<u64>,
    mine: Option<u64>,
    /// When a pass that is due stops waiting for that, and when a busy volume
    /// is asked about it again.
    late: Option<u64>,
    ask: u64,
}

struct Owed {
    since: u64,
    mark: u64,
    look: u64,
}

impl Watched {
    pub fn new(cell: BackendCell) -> Self {
        Self { cell, owed: None, refused: false, losses: 0, unkept: 0, idle: None, mine: None, late: None, ask: 0 }
    }

    pub fn is(&self, cell: &BackendCell) -> bool {
        alloc::sync::Arc::ptr_eq(&self.cell, cell)
    }

    /// When to look again (`None`: it owes nothing), or that its time to be
    /// flushed has come. Without a clock (`now_ms`: `None`) every change is
    /// due. A volume that is always busy has its history thinned meanwhile,
    /// but never in place of a flush.
    fn turn(&mut self, now_ms: Option<u64>) -> Turn {
        match (self.due(now_ms), now_ms) {
            (Turn::Look(_), Some(now)) if self.is_late(now) => Turn::Tidy,
            (turn, _) => turn,
        }
    }

    fn is_late(&mut self, now: u64) -> bool {
        if now < self.ask {
            return false;
        }
        self.ask = now.saturating_add(LATE_GAP_MS);
        if self.cell.lock().tidy_due(crate::sync::unix_ms()) != Some(0) {
            self.late = None;
            return false;
        }
        now >= *self.late.get_or_insert(now.saturating_add(LATE_MS))
    }

    fn due(&mut self, now_ms: Option<u64>) -> Turn {
        let now = now_ms.unwrap_or(0);
        let mut engine = self.cell.lock();
        let Some(mark) = engine.unsynced() else {
            self.owed = None;
            let (Some(_), Some(due)) = (now_ms, engine.tidy_due(crate::sync::unix_ms())) else { return Turn::Look(None) };
            let at = now.saturating_add(due).max(*self.idle.get_or_insert(now) + IDLE_MS);
            return if at <= now { Turn::Tidy } else { Turn::Look(Some(at)) };
        };
        if self.mine != Some(mark) {
            self.idle = None;
        }
        if now_ms.is_none() || engine.pressed() {
            return Turn::Fence;
        }
        let since = match &self.owed {
            Some(owed) if now < owed.look => return Turn::Look(Some(owed.look)),
            Some(owed) if owed.mark == mark || now.saturating_sub(owed.since) >= OVERDUE_MS => return Turn::Fence,
            Some(owed) => owed.since,
            None => now,
        };
        let look = (now + QUIET_MS).min(since + OVERDUE_MS);
        self.owed = Some(Owed { since, mark, look });
        Turn::Look(Some(look))
    }

    /// The fence that began at `since` is over. Answers when to look again
    /// and a refusal nobody has heard of.
    fn fenced(&mut self, since: u64, now: u64, result: Result<bool, FsError>) -> (Option<u64>, Option<News>) {
        let refused = result.is_err();
        let told = core::mem::replace(&mut self.refused, refused);
        // What changed while the disk was at it waits for the next one. A
        // refused fence is tried again (a full volume may find room), or
        // given up (a dead one): `unsynced` tells.
        let since = if refused { now } else { since };
        let look = (now + QUIET_MS).min(since + OVERDUE_MS).max(now + 1);
        let mut engine = self.cell.lock();
        self.owed = engine.unsynced().map(|mark| Owed { since, mark, look });
        // A lost write stays for its file's FSYNC: the log only hears of it.
        let losses = engine.losses();
        let lost = losses > core::mem::replace(&mut self.losses, losses);
        let news = result.err().filter(|_| !told).or(lost.then_some(FsError::Io));
        // Nothing left to do but, some day, to thin its history.
        let look = self.owed.as_ref().map(|owed| owed.look).or(engine.tidy_due(crate::sync::unix_ms()).map(|_| look));
        (look, news.map(News::Refused).or_else(|| Self::unkept(&mut self.unkept, engine.unkept())))
    }

    /// States were not kept since the log last heard of it.
    fn unkept(known: &mut u64, now: u64) -> Option<News> {
        (now > core::mem::replace(known, now)).then_some(News::Unkept(now))
    }

    /// A piece of the thinning is over (`None`: not now): when to look again.
    /// The changes that wait for a flush do not wait longer for it.
    fn tidied(&mut self, now: u64, result: Option<Result<(), FsError>>) -> (Option<u64>, Option<News>) {
        let mut engine = self.cell.lock();
        self.mine = engine.unsynced();
        if engine.tidy_due(crate::sync::unix_ms()) != Some(0) {
            self.late = None;
        }
        let refused = result.and_then(Result::err).filter(|_| !core::mem::replace(&mut self.refused, true));
        let look = now + if result.is_none() { QUIET_MS } else { 1 };
        let look = self.owed.as_ref().map_or(look, |owed| look.min(owed.look)).max(now + 1);
        (Some(look), refused.map(News::Refused).or_else(|| Self::unkept(&mut self.unkept, engine.unkept())))
    }
}

enum Turn {
    Look(Option<u64>),
    Fence,
    Tidy,
}

/// The flusher's look at its volumes: those whose time has come are flushed.
/// Answers when to look again. `volumes` is locked for moments only: the
/// front changes it ([`Lanes::watch`]) and must not wait for a disk.
pub fn look(
    volumes: &Lock<Vec<Watched>>,
    clock: &dyn Fn() -> Option<u64>,
    tell: &mut dyn FnMut(News),
) -> Option<u64> {
    let mut next: Option<u64> = None;
    let cells: Vec<BackendCell> = volumes.lock().iter().map(|v| v.cell.clone()).collect();
    for cell in cells {
        let now = clock();
        // One that is gone from the list is somebody else's now.
        let turn = volumes.lock().iter_mut().find(|v| v.is(&cell)).map(|v| v.turn(now));
        let again = match turn {
            None => continue,
            Some(Turn::Look(again)) => again,
            Some(Turn::Fence) => {
                let result = cell.fence();
                let after = clock().unwrap_or(0);
                let known = volumes.lock().iter_mut().find(|v| v.is(&cell)).map(|v| v.fenced(now.unwrap_or(0), after, result));
                let Some((again, news)) = known else { continue };
                news.into_iter().for_each(&mut *tell);
                again
            }
            Some(Turn::Tidy) => {
                let result = cell.tidy();
                let after = clock().unwrap_or(0);
                let known = volumes.lock().iter_mut().find(|v| v.is(&cell)).map(|v| v.tidied(after, result));
                let Some((again, news)) = known else { continue };
                news.into_iter().for_each(&mut *tell);
                again
            }
        };
        next = next.into_iter().chain(again).min();
    }
    next
}

/// A flusher's round: its jobs, then a look at its volumes (`look`). A look
/// after each job, too: a stream of them must not put off what is due.
/// Answers whether jobs still wait and when to look again.
pub fn round(
    jobs: &mut Lane,
    next: &mut dyn FnMut() -> Option<Job>,
    finished: &mut dyn FnMut(Option<bool>, Done),
    look: &mut dyn FnMut() -> Option<u64>,
) -> (bool, Option<u64>) {
    let waits = jobs.run(next, &mut |changed, done| {
        finished(changed, done);
        look();
    });
    (waits, look())
}

/// The workers, as the front sees them.
pub trait Lanes {
    /// Queues `job` on its lane, for the worker or the flusher; `Err` hands
    /// it back (a full queue: the front runs it itself).
    fn submit(&mut self, job: Job) -> Result<(), Job>;
    /// A finished job, if any.
    fn take(&mut self) -> Option<Done>;
    /// The mounted volumes with their lanes, after any change of them: each
    /// lane keeps its own ones durable ([`Watched`]).
    fn watch(&mut self, _volumes: &[(usize, BackendCell)]) {}
    /// The front changed a volume of `lane`: its flusher may be asleep.
    /// `pressed`: it should not wait for the changes' time.
    fn unsynced(&mut self, _lane: usize, _pressed: bool) {}
    /// Waits a moment for a job to finish (the front draining a lane).
    fn wait(&mut self) {
        crate::sync::relax();
    }
}

/// Lanes for host tests: jobs wait in a queue until the test runs them.
#[derive(Default, Clone)]
pub struct QueueLanes {
    inner: alloc::rc::Rc<core::cell::RefCell<QueueInner>>,
}

#[derive(Default)]
struct QueueInner {
    jobs: alloc::collections::VecDeque<Job>,
    done: alloc::collections::VecDeque<Done>,
    refuse: bool,
    volumes: Lock<Vec<Watched>>,
    woken: usize,
}

impl QueueLanes {
    /// Runs every queued job; answers how many ran.
    pub fn run_all(&self) -> usize {
        let mut ran = 0;
        loop {
            let job = self.inner.borrow_mut().jobs.pop_front();
            let Some(mut job) = job else { return ran };
            let done = job.done();
            self.inner.borrow_mut().done.push_back(done);
            ran += 1;
        }
    }

    pub fn queued(&self) -> usize {
        self.inner.borrow().jobs.len()
    }

    /// How many times the front told of a changed volume.
    pub fn woken(&self) -> usize {
        self.inner.borrow().woken
    }

    /// One look of the flusher at its volumes: when the next is due.
    pub fn look(&self, now_ms: u64) -> Option<u64> {
        look(&self.inner.borrow().volumes, &|| Some(now_ms), &mut |_| {})
    }

    /// Refuse submissions from now on (a full queue).
    pub fn refuse(&self, refuse: bool) {
        self.inner.borrow_mut().refuse = refuse;
    }

    pub fn boxed(&self) -> Box<dyn Lanes> {
        Box::new(self.clone())
    }
}

impl Lanes for QueueLanes {
    fn submit(&mut self, job: Job) -> Result<(), Job> {
        let mut inner = self.inner.borrow_mut();
        if inner.refuse {
            return Err(job);
        }
        inner.jobs.push_back(job);
        Ok(())
    }

    fn take(&mut self) -> Option<Done> {
        self.inner.borrow_mut().done.pop_front()
    }

    fn watch(&mut self, volumes: &[(usize, BackendCell)]) {
        *self.inner.borrow().volumes.lock() = volumes.iter().map(|(_, cell)| Watched::new(cell.clone())).collect();
    }

    fn unsynced(&mut self, _lane: usize, _pressed: bool) {
        self.inner.borrow_mut().woken += 1;
    }

    fn wait(&mut self) {
        self.run_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{FsBackend, FsError, Kind, NodeStat};
    use crate::disk::{Disk, MemDisk, Slice};
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

    /// A backend that only owes: `mark` (0 — nothing), `flushes`, `refuse`,
    /// `pressed`, and `during` — the mark a change leaves while it flushes.
    #[derive(Default)]
    struct Debts {
        mark: AtomicU64,
        flushes: AtomicU64,
        refuse: AtomicU64,
        pressed: AtomicU64,
        during: AtomicU64,
        /// Pieces of thinning left, and how many were done.
        old: AtomicU64,
        tidied: AtomicU64,
        /// Every second read meets a flush of this disk.
        slow: Option<Slice>,
        reads: AtomicU64,
        released: AtomicU64,
        closed: AtomicU64,
    }

    impl FsBackend for Arc<Debts> {
        fn root(&self) -> NodeId {
            0
        }
        fn lookup(&self, _: NodeId, _: &str) -> Result<NodeId, FsError> {
            Err(FsError::NoFile)
        }
        fn stat(&self, _: NodeId) -> Option<NodeStat> {
            None
        }
        fn readdir(&self, _: NodeId) -> Result<Vec<(String, NodeStat)>, FsError> {
            Err(FsError::NoFile)
        }
        fn read(&self, _: NodeId, _: u64, out: &mut [u8]) -> Result<u32, FsError> {
            let slice = self.slow.as_ref().ok_or(FsError::NoFile)?;
            if self.reads.fetch_add(1, SeqCst) % 2 == 1 {
                let mut read = Ok(());
                slice.disk().flush(|| read = slice.read_sectors(0, &mut [0; 512])).unwrap();
                read.map_err(|_| FsError::Io)?;
            }
            Ok(out.len() as u32)
        }
        fn tend(&mut self) -> bool {
            self.slow.is_some()
        }
        fn write(&mut self, _: NodeId, _: u64, _: &[u8], _: u64) -> Result<u32, FsError> {
            Err(FsError::NoFile)
        }
        fn create(&mut self, _: NodeId, _: &str, _: Kind, _: &str, _: u64) -> Result<NodeId, FsError> {
            Err(FsError::NoFile)
        }
        fn remove(&mut self, _: NodeId, _: &str, _: u64) -> Result<NodeId, FsError> {
            Err(FsError::NoFile)
        }
        fn statvfs(&self) -> Result<fs::StatVfs, FsError> {
            Err(FsError::NoFile)
        }
        fn release(&mut self, _: NodeId) {
            self.released.fetch_add(1, SeqCst);
        }
        fn closed(&mut self, _: NodeId) {
            self.closed.fetch_add(1, SeqCst);
        }
        fn flush(&mut self) -> Result<(), FsError> {
            self.flushes.fetch_add(1, SeqCst);
            if self.refuse.load(SeqCst) != 0 {
                return Err(FsError::NoSpace);
            }
            self.mark.store(self.during.swap(0, SeqCst), SeqCst);
            Ok(())
        }
        fn pressed(&self) -> bool {
            self.pressed.load(SeqCst) != 0
        }
        fn tidy_due(&mut self, now_ms: Option<u64>) -> Option<u64> {
            assert!(now_ms.is_some());
            match self.old.load(SeqCst) {
                0 => (self.tidied.load(SeqCst) != 0).then_some(3_600_000),
                _ => Some(0),
            }
        }
        fn tidy(&mut self) -> Result<(), FsError> {
            self.old.fetch_sub(1, SeqCst);
            // Every second piece finds something to drop.
            if self.tidied.fetch_add(1, SeqCst) % 2 == 1 {
                self.mark.fetch_add(100, SeqCst);
            }
            Ok(())
        }
        fn unsynced(&self) -> Option<u64> {
            Some(self.mark.load(SeqCst)).filter(|&m| m != 0)
        }
    }

    fn watched() -> (Arc<Debts>, Lock<Vec<Watched>>) {
        let debts = Arc::new(Debts::default());
        (debts.clone(), Lock::new(Vec::from([Watched::new(crate::shared::cell(Box::new(debts)))])))
    }

    /// One look: when the next is due, and the refusal it told of.
    fn turn(volumes: &Lock<Vec<Watched>>, now: Option<u64>) -> (Option<u64>, Option<News>) {
        let mut told = None;
        let next = look(volumes, &|| now, &mut |news| told = Some(news));
        (next, told)
    }

    #[test]
    fn a_quiet_volume_is_flushed_after_a_second() {
        let (debts, volumes) = watched();
        assert_eq!(turn(&volumes, Some(10)), (None, None), "nothing owed: no deadline");
        debts.mark.store(1, SeqCst);
        assert_eq!(turn(&volumes, Some(100)), (Some(1100), None));
        assert_eq!(turn(&volumes, Some(600)), (Some(1100), None), "an early wake changes nothing");
        assert_eq!(debts.flushes.load(SeqCst), 0);
        assert_eq!(turn(&volumes, Some(1100)), (None, None));
        assert_eq!(debts.flushes.load(SeqCst), 1);
    }

    #[test]
    fn a_busy_volume_waits_no_longer_than_three_seconds() {
        let (debts, volumes) = watched();
        let mut now = 0;
        for mark in 1.. {
            debts.mark.store(mark, SeqCst);
            match turn(&volumes, Some(now)).0 {
                Some(look) => now = look,
                None => break,
            }
        }
        assert_eq!((now, debts.flushes.load(SeqCst)), (3000, 1));
    }

    #[test]
    fn a_pressed_volume_does_not_wait() {
        let (debts, volumes) = watched();
        debts.mark.store(1, SeqCst);
        debts.pressed.store(1, SeqCst);
        assert_eq!(turn(&volumes, Some(5)), (None, None));
        assert_eq!(debts.flushes.load(SeqCst), 1);
    }

    /// History is thinned when nobody has changed the volume for a while; what
    /// that changes itself does not count, what others change does.
    #[test]
    fn old_history_waits_for_a_quiet_volume() {
        let (debts, volumes) = watched();
        debts.old.store(4, SeqCst);
        debts.mark.store(1, SeqCst);
        let mut now = 0;
        let mut run = |until: u64| {
            while let Some(next) = turn(&volumes, Some(now)).0.filter(|&next| next <= until) {
                assert!(next > now, "a look that does not wait");
                now = next;
            }
            debts.tidied.load(SeqCst)
        };
        assert_eq!(run(1_000), 0);
        assert_eq!(debts.flushes.load(SeqCst), 1);
        assert_eq!(run(10_900), 0);
        // Two pieces, a fence for what the second one dropped, two more.
        assert_eq!(run(11_500), 2);
        debts.mark.store(500, SeqCst);
        assert_eq!(run(20_000), 2, "somebody is at work again");
        assert_eq!(run(30_000), 4);
        assert_eq!(run(3_000_000), 4);
        assert_eq!(turn(&volumes, Some(3_000_000)).0, Some(6_600_000), "the next pass");
    }

    /// Somebody writes all the time: the history of such a volume grows old
    /// all the same, and its changes are flushed no later for it.
    #[test]
    fn old_history_does_not_wait_for_ever() {
        let (debts, volumes) = watched();
        debts.old.store(3, SeqCst);
        let mut early = 0;
        for now in (0..LATE_MS + 60_000).step_by(250) {
            debts.mark.store(now + 1, SeqCst);
            let before = debts.flushes.load(SeqCst);
            while turn(&volumes, Some(now)).0.is_some_and(|next| next <= now + 1) {}
            if now % (OVERDUE_MS + 250) == 0 && now != 0 {
                assert!(debts.flushes.load(SeqCst) > early, "at {now}");
                early = debts.flushes.load(SeqCst);
            }
            assert!(debts.flushes.load(SeqCst) <= before + 1);
            if now < LATE_MS {
                assert_eq!(debts.tidied.load(SeqCst), 0, "at {now}");
            }
        }
        assert_eq!((debts.old.load(SeqCst), debts.tidied.load(SeqCst)), (0, 3));
    }

    /// The disk is busy with another volume whenever a piece is late: the
    /// changes are flushed when they are due all the same, looked at only when
    /// the volume asked for it. One that is pressed is flushed first.
    #[test]
    fn late_thinning_never_takes_the_place_of_a_flush() {
        let debts = Arc::new(Debts::default());
        let mut volume = Watched::new(crate::shared::cell(Box::new(debts.clone())));
        debts.old.store(3, SeqCst);
        debts.mark.store(1, SeqCst);
        assert!(matches!(volume.turn(Some(0)), Turn::Look(_)));
        let (mut now, mut last, mut fences, mut refused) = (LATE_MS, LATE_MS, 0, 0);
        while now < LATE_MS + 60_000 {
            // Somebody writes before every look.
            debts.mark.fetch_add(1, SeqCst);
            let next = match volume.turn(Some(now)) {
                Turn::Look(next) => next,
                Turn::Fence => {
                    assert!(now - last <= OVERDUE_MS + 1, "{last} to {now}");
                    (last, fences) = (now, fences + 1);
                    volume.fenced(now, now, Ok(true)).0
                }
                Turn::Tidy => {
                    refused += 1;
                    volume.tidied(now, None).0
                }
            };
            let next = next.unwrap();
            assert!(next > now);
            now = next;
        }
        assert!(fences >= 19 && refused >= 19, "{fences} {refused}");
        debts.pressed.store(1, SeqCst);
        assert!(matches!(volume.turn(Some(now + LATE_MS)), Turn::Fence));
    }

    /// A long read that gets one piece further between two flushes never
    /// comes to hold the volume through one.
    #[test]
    fn a_read_that_gets_on_keeps_giving_way() {
        let slice = Slice::whole(Disk::shared(Box::new(MemDisk::new(8, 512))), false);
        let backend = Arc::new(Debts { slow: Some(slice.clone()), ..Debts::default() });
        let cell = crate::shared::cell_on(Box::new(backend), slice);
        let pieces = 3 * CUTS_MAX as usize;
        let mut out = alloc::vec![0u8; pieces * FILL_CHUNK];
        let mut job = Job::new(1, 0, cell, 0, 0, Work::Read { dst: out.as_mut_ptr(), len: out.len(), fill: true });
        for piece in 1..pieces {
            assert!(job.attempt().is_none());
            assert_eq!((job.moved, job.cut), (piece * FILL_CHUNK, 1));
        }
        assert_eq!(job.attempt(), Some(Ok((out.len() as u32, 0))));
    }

    /// The volume hears of every close: the next change of the file is a new
    /// editing session. A flush only puts off the work with the disk.
    /// Whoever opens a menu during an installation does not wait for the
    /// four megabytes of a COPY.
    #[test]
    fn a_copy_gives_way_after_every_piece() {
        use crate::ramfs::RamFs;
        let body: Vec<u8> = (0..fs::FS_COPY_MAX as u32 + 5).map(|i| (i * 7 >> 3) as u8).collect();
        let file = |bytes: &[u8]| {
            let mut ram = RamFs::new();
            let root = ram.root();
            let node = ram.create(root, "file", Kind::File, "u", 0).unwrap();
            ram.write(node, 0, bytes, 0).unwrap();
            (crate::shared::cell(alloc::boxed::Box::new(ram)), node)
        };
        let ((from, source), (to, node)) = (file(&body), file(b""));
        let mut small = [0u8; 4];
        let copy = || Job::new(1, 0, to.clone(), node, 0, Work::Copy { from: from.clone(), node: source, now_ms: 0 });
        let read = Job::new(2, 0, from.clone(), source, 0, Work::Read { dst: small.as_mut_ptr(), len: 4, fill: false });
        let mut jobs = VecDeque::from([copy(), read]);
        let mut done = Vec::new();
        let waits = Lane::default().run(&mut || jobs.pop_front(), &mut |_, d| done.push((d.id, d.result)));
        assert!(!waits, "nothing keeps a copy");
        assert_eq!(done, [(2, Ok(4)), (1, Ok(fs::FS_COPY_MAX as u32))]);
        assert_eq!(small, body[..4]);
        // The rest, and the end; a copy that runs here does the same.
        let mut rest = copy();
        rest.offset = fs::FS_COPY_MAX;
        assert_eq!(rest.run(), Ok((5, 0)));
        rest = copy();
        rest.offset = body.len() as u64;
        assert_eq!(rest.run(), Ok((0, 0)));
        let mut out = alloc::vec![0; body.len() + 1];
        assert_eq!(to.lock().read(node, 0, &mut out), Ok(body.len() as u32));
        assert!(out[..body.len()] == body[..]);
    }

    #[test]
    fn a_close_during_a_flush_is_not_lost() {
        let slice = Slice::whole(Disk::shared(Box::new(MemDisk::new(8, 512))), false);
        let backend = Arc::new(Debts { slow: Some(slice.clone()), ..Debts::default() });
        let mut shared = crate::shared::SharedBackend(crate::shared::cell_on(Box::new(backend.clone()), slice.clone()));
        let heard = || (backend.released.load(SeqCst), backend.closed.load(SeqCst));
        shared.release(1);
        assert_eq!(heard(), (1, 0));
        slice.disk().flush(|| shared.release(1)).unwrap();
        assert_eq!(heard(), (1, 1));
        shared.release(1);
        assert_eq!(heard(), (2, 1));
    }

    /// A program that writes and syncs without a pause must not put off the
    /// changes of the others.
    #[test]
    fn a_stream_of_jobs_does_not_put_off_a_flush() {
        let (debts, volumes) = watched();
        debts.mark.store(1, SeqCst);
        let busy = crate::shared::cell(Box::new(crate::ramfs::RamFs::new()));
        let clock = core::cell::Cell::new(0);
        let (mut left, mut flushed_at) = (20, None);
        let (waits, _) = round(
            &mut Lane::default(),
            &mut || {
                clock.set(clock.get() + 300);
                left -= 1;
                (left >= 0).then(|| Job::new(left as u64, 0, busy.clone(), 0, 0, Work::Fence))
            },
            &mut |_, done| {
                if debts.flushes.load(SeqCst) == 1 {
                    flushed_at.get_or_insert(done.id);
                }
            },
            &mut || look(&volumes, &|| Some(clock.get()), &mut |_| {}),
        );
        assert!(!waits);
        assert!(flushed_at.is_some_and(|left| left > 10), "{flushed_at:?}: only when the stream dried up");
    }

    /// What was changed while the disk was at it is as old as the flush: it
    /// waits for the next one no longer than anything else.
    #[test]
    fn changes_during_a_flush_wait_from_its_beginning() {
        let (debts, volumes) = watched();
        debts.mark.store(1, SeqCst);
        debts.during.store(2, SeqCst);
        assert_eq!(turn(&volumes, Some(0)), (Some(1000), None));
        let clock = core::cell::Cell::new(0);
        // It began at 1000 and took till 3900.
        let now = || Some(1000 + 2900 * clock.replace(1));
        assert_eq!(look(&volumes, &now, &mut |_| {}), Some(4000));
        assert_eq!(debts.flushes.load(SeqCst), 1);
        debts.mark.store(3, SeqCst);
        assert_eq!(turn(&volumes, Some(4000)), (None, None), "three seconds are over, quiet or not");
        assert_eq!(debts.flushes.load(SeqCst), 2);
    }

    /// A look that was late for the unmount must not touch the disk: it may
    /// hold another volume by now.
    #[test]
    fn an_unmounted_volume_is_not_flushed() {
        let (debts, volumes) = watched();
        let cell = volumes.lock()[0].cell.clone();
        crate::shared::SharedBackend(cell.clone()).unmount().unwrap();
        assert_eq!(debts.flushes.load(SeqCst), 1);
        debts.mark.store(1, SeqCst);
        assert_eq!(cell.fence(), Ok(true));
        assert_eq!(debts.flushes.load(SeqCst), 1);
    }

    #[test]
    fn a_refusal_is_told_once_and_tried_again() {
        let (debts, volumes) = watched();
        debts.refuse.store(1, SeqCst);
        debts.mark.store(1, SeqCst);
        let mut now = 0;
        let mut told = 0;
        for _ in 0..6 {
            let (look, news) = turn(&volumes, Some(now));
            told += u32::from(news.is_some());
            now = look.expect("still owed");
        }
        assert_eq!((told, debts.flushes.load(SeqCst)), (1, 5));
        debts.refuse.store(0, SeqCst);
        assert_eq!(turn(&volumes, Some(now)), (None, None));
        // Without a clock nothing waits.
        debts.mark.store(7, SeqCst);
        assert_eq!(turn(&volumes, None), (None, None));
        assert_eq!(debts.flushes.load(SeqCst), 7);
    }

    /// APPEND jobs anchor at the live end: two jobs on one lane
    /// interleave (the second's anchor is the first's new end), never
    /// overwrite — the race the client's cached size always loses.
    #[test]
    fn append_jobs_anchor_at_the_live_end() {
        let cell = crate::shared::cell(alloc::boxed::Box::new(crate::ramfs::RamFs::new()));
        let node = {
            let mut b = cell.lock();
            let root = b.root();
            let f = b.create(root, "log", Kind::File, "t", 1).unwrap();
            b.write(f, 0, b"0123", 2).unwrap();
            f
        };
        let a = *b"AAAA";
        let b = *b"BB";
        let mut first = Job::new(1, 0, cell.clone(), node, 0, Work::Append { src: a.as_ptr(), len: 4, now_ms: 3 });
        let done = first.done();
        assert_eq!(done.result, Ok(4));
        assert_eq!(done.result1, 8, "4 байта на конце 4");

        let mut second = Job::new(2, 0, cell.clone(), node, 0, Work::Append { src: b.as_ptr(), len: 2, now_ms: 4 });
        let done = second.done();
        assert_eq!(done.result, Ok(2));
        assert_eq!(done.result1, 10, "второй встал ЗА первым");

        let engine = cell.lock();
        let mut back = alloc::vec![0u8; 10];
        assert_eq!(engine.read(node, 0, &mut back), Ok(10));
        assert_eq!(back, b"0123AAAABB"[..10].to_vec());
    }
}
