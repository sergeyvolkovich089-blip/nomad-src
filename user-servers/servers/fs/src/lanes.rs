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
    /// FSYNC of the whole volume.
    Fence,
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
    /// Bytes a `fill` read before a flush got in its way.
    moved: usize,
    /// Tries in a row that a flush cut short.
    cut: u32,
    /// The disk knows that it waits ([`crate::disk::Disk::wait`]).
    waits: bool,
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
        Self { id, lane, cell, node, offset, work, moved: 0, cut: 0, waits: false }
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

    /// The transfer. Each engine call takes the volume's lock for
    /// itself. Answers the count moved (or the FS status) and the
    /// second reply word (APPEND's new end; `0` elsewhere). `None`: the
    /// disk is flushing (a fence: a group is open) — the same call again
    /// later goes on from there.
    fn attempt(&mut self) -> Option<Result<(u32, u64), u64>> {
        let status = |e: FsError| e.status();
        if self.cell.writes_flush() && matches!(self.work, Work::Write { .. } | Work::Append { .. }) {
            self.cell.courtesy();
        }
        match self.work {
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
            crate::sync::relax();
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
            Work::Write { .. } | Work::Append { .. } => self.cell.writes_flush(),
            Work::Read { .. } => false,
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
            for _ in 0..self.aside.len() {
                let Some(job) = self.aside.pop_front() else { break };
                if job.cell.flushing() {
                    self.aside.push_back(job);
                    continue;
                }
                self.turn(job, finished);
            }
            let Some(job) = (self.aside.len() < ASIDE_MAX).then(&mut *next).flatten() else {
                return !self.aside.is_empty();
            };
            self.turn(job, finished);
        }
    }

    fn turn(&mut self, mut job: Job, finished: &mut dyn FnMut(Option<bool>, Done)) {
        match job.attempt() {
            Some(result) => {
                let done = job.as_done(result);
                let changes = matches!(job.work, Work::Write { .. } | Work::Append { .. });
                let pressed = changes.then(|| job.cell.lock().pressed());
                job.wait(false);
                drop(job);
                finished(pressed, done);
            }
            None => {
                job.wait(true);
                self.aside.push_back(job);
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

/// A volume whose changes a flusher makes durable: a program that wants more
/// asks for FSYNC, the others lose the last seconds at most.
pub struct Watched {
    cell: BackendCell,
    owed: Option<Owed>,
    /// The refusal was reported; the next one is the same story.
    refused: bool,
    /// Lost writes the log knows of.
    losses: u64,
}

struct Owed {
    since: u64,
    mark: u64,
    look: u64,
}

impl Watched {
    pub fn new(cell: BackendCell) -> Self {
        Self { cell, owed: None, refused: false, losses: 0 }
    }

    pub fn is(&self, cell: &BackendCell) -> bool {
        alloc::sync::Arc::ptr_eq(&self.cell, cell)
    }

    /// When to look again (`None`: it owes nothing), or that its time to be
    /// flushed has come. Without a clock (`now_ms`: `None`) every change is
    /// due.
    fn turn(&mut self, now_ms: Option<u64>) -> Turn {
        let now = now_ms.unwrap_or(0);
        let engine = self.cell.lock();
        let Some(mark) = engine.unsynced() else {
            self.owed = None;
            return Turn::Look(None);
        };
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
    fn fenced(&mut self, since: u64, now: u64, result: Result<bool, FsError>) -> (Option<u64>, Option<FsError>) {
        let refused = result.is_err();
        let told = core::mem::replace(&mut self.refused, refused);
        // What changed while the disk was at it waits for the next one. A
        // refused fence is tried again (a full volume may find room), or
        // given up (a dead one): `unsynced` tells.
        let since = if refused { now } else { since };
        let look = (now + QUIET_MS).min(since + OVERDUE_MS).max(now + 1);
        let engine = self.cell.lock();
        self.owed = engine.unsynced().map(|mark| Owed { since, mark, look });
        // A lost write stays for its file's FSYNC: the log only hears of it.
        let losses = engine.losses();
        let lost = losses > core::mem::replace(&mut self.losses, losses);
        let news = result.err().filter(|_| !told).or(lost.then_some(FsError::Io));
        (self.owed.as_ref().map(|owed| owed.look), news)
    }
}

enum Turn {
    Look(Option<u64>),
    Fence,
}

/// The flusher's look at its volumes: those whose time has come are flushed.
/// Answers when to look again. `volumes` is locked for moments only: the
/// front changes it ([`Lanes::watch`]) and must not wait for a disk.
pub fn look(
    volumes: &Lock<Vec<Watched>>,
    clock: &dyn Fn() -> Option<u64>,
    refused: &mut dyn FnMut(FsError),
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
                if let Some(error) = news {
                    refused(error);
                }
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
        fn unsynced(&self) -> Option<u64> {
            Some(self.mark.load(SeqCst)).filter(|&m| m != 0)
        }
    }

    fn watched() -> (Arc<Debts>, Lock<Vec<Watched>>) {
        let debts = Arc::new(Debts::default());
        (debts.clone(), Lock::new(Vec::from([Watched::new(crate::shared::cell(Box::new(debts)))])))
    }

    /// One look: when the next is due, and the refusal it told of.
    fn turn(volumes: &Lock<Vec<Watched>>, now: Option<u64>) -> (Option<u64>, Option<FsError>) {
        let mut told = None;
        let next = look(volumes, &|| now, &mut |error| told = Some(error));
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
