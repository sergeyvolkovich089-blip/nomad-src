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
//! Order: one lane runs its jobs in order, and the front never runs a
//! second request of a client while the first's reply is pending (the
//! ring client waits for each reply), so a client's own requests stay
//! ordered. A batch's journal group waits for the lane to drain before
//! it opens (`FsServer::quiesce`), so no worker write lands inside it.

use alloc::boxed::Box;

use crate::backend::NodeId;
use crate::shared::BackendCell;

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
}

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
    /// The transfer. Each engine call takes the volume's lock for
    /// itself. Answers the count moved (or the FS status) and the
    /// second reply word (APPEND's new end; `0` elsewhere).
    pub fn run(&self) -> Result<(u32, u64), u64> {
        let status = |e: crate::backend::FsError| e.status();
        match self.work {
            Work::Read { dst, len, fill } => {
                // SAFETY: `[dst, dst + len)` is mapped writable and
                // reserved for this job (the type's contract).
                let out = unsafe { core::slice::from_raw_parts_mut(dst, len) };
                if !fill {
                    let n = self.cell.lock().read(self.node, self.offset, out).map_err(status)?;
                    return Ok((n, 0));
                }
                let mut done = 0usize;
                while done < len {
                    let end = len.min(done + FILL_CHUNK);
                    let n = self.cell.lock().read(self.node, self.offset + done as u64, &mut out[done..end]).map_err(status)?;
                    if n == 0 {
                        break;
                    }
                    done += n as usize;
                }
                u32::try_from(done).map(|n| (n, 0)).map_err(|_| fs::FS_E_BOUNDS)
            }
            Work::Write { src, len, now_ms } => {
                // SAFETY: as above, readable.
                let data = unsafe { core::slice::from_raw_parts(src, len) };
                let n = self.cell.lock().write(self.node, self.offset, data, now_ms).map_err(status)?;
                Ok((n, 0))
            }
            Work::Append { src, len, now_ms } => {
                // SAFETY: as above, readable. The anchor: the file's
                // CURRENT end, resolved under the lane's own
                // serialization (one lane runs its jobs in order, so
                // two appenders interleave instead of racing the sizes
                // they each cached).
                let data = unsafe { core::slice::from_raw_parts(src, len) };
                let mut engine = self.cell.lock();
                let end = engine
                    .stat_brief(self.node)
                    .map(|st| st.size)
                    .ok_or(fs::FS_E_IO)?;
                let n = engine.write(self.node, end, data, now_ms).map_err(status)?;
                Ok((n, end + u64::from(n)))
            }
        }
    }

    pub fn done(&self) -> Done {
        let (result, result1) = match self.run() {
            Ok((n, r1)) => (Ok(n), r1),
            Err(e) => (Err(e), 0),
        };
        Done { id: self.id, result, result1 }
    }
}

/// A changed volume is flushed once nothing changed for this long…
const QUIET_MS: u64 = 1000;
/// …and at the latest this long after the worker saw the first change. It
/// may see it a [`QUIET_MS`] late, asleep over another volume. НФТ-3 gives
/// five seconds: the rest is for the flush itself.
const OVERDUE_MS: u64 = 3000;

/// A volume whose changes a worker makes durable: a program that wants more
/// asks for FSYNC, the others lose the last seconds at most.
pub struct Watched {
    cell: BackendCell,
    owed: Option<Owed>,
    /// The refusal was reported; the next one is the same story.
    refused: bool,
}

struct Owed {
    since: u64,
    mark: u64,
    look: u64,
}

impl Watched {
    pub fn new(cell: BackendCell) -> Self {
        Self { cell, owed: None, refused: false }
    }

    pub fn is(&self, cell: &BackendCell) -> bool {
        alloc::sync::Arc::ptr_eq(&self.cell, cell)
    }

    /// Looks at the volume and flushes it if its time has come. Answers
    /// when to look again (`None`: it owes nothing) and a refusal nobody
    /// has heard of. Without a clock (`now_ms`: `None`) every change is due.
    pub fn turn(&mut self, now_ms: Option<u64>) -> (Option<u64>, Option<crate::backend::FsError>) {
        let now = now_ms.unwrap_or(0);
        if let Some(owed) = self.owed.as_ref().filter(|owed| now_ms.is_some() && now < owed.look) {
            return (Some(owed.look), None);
        }
        let mut engine = self.cell.lock();
        let Some(mark) = engine.unsynced() else {
            self.owed = None;
            return (None, None);
        };
        let since = self.owed.as_ref().map_or(now, |owed| owed.since);
        let quiet = self.owed.as_ref().is_some_and(|owed| owed.mark == mark);
        let mut news = None;
        if quiet || now.saturating_sub(since) >= OVERDUE_MS || now_ms.is_none() {
            let result = engine.flush();
            if result.is_ok() {
                (self.owed, self.refused) = (None, false);
                return (None, None);
            }
            news = result.err().filter(|_| !core::mem::replace(&mut self.refused, true));
            // Still owed (a full volume may find room) or given up (a dead
            // one): `unsynced` tells next time.
        }
        let since = if news.is_some() || self.refused { now } else { since };
        let look = (now + QUIET_MS).min(since + OVERDUE_MS);
        self.owed = Some(Owed { since, mark, look });
        (Some(look), news)
    }
}

/// The workers, as the front sees them.
pub trait Lanes {
    /// Queues `job` on its lane; `Err` hands it back (a full queue: the
    /// front runs it itself).
    fn submit(&mut self, job: Job) -> Result<(), Job>;
    /// A finished job, if any.
    fn take(&mut self) -> Option<Done>;
    /// The mounted volumes with their lanes, after any change of them: each
    /// lane keeps its own ones durable ([`Watched`]).
    fn watch(&mut self, _volumes: &[(usize, BackendCell)]) {}
    /// The front changed a volume of `lane`: its worker may be asleep.
    fn unsynced(&mut self, _lane: usize) {}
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
    volumes: alloc::vec::Vec<Watched>,
    woken: usize,
}

impl QueueLanes {
    /// Runs every queued job; answers how many ran.
    pub fn run_all(&self) -> usize {
        let mut ran = 0;
        loop {
            let job = self.inner.borrow_mut().jobs.pop_front();
            let Some(job) = job else { return ran };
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

    /// One look of the worker at its volumes: when the next is due.
    pub fn look(&self, now_ms: u64) -> Option<u64> {
        self.inner.borrow_mut().volumes.iter_mut().filter_map(|v| v.turn(Some(now_ms)).0).min()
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
        self.inner.borrow_mut().volumes = volumes.iter().map(|(_, cell)| Watched::new(cell.clone())).collect();
    }

    fn unsynced(&mut self, _lane: usize) {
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
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

    /// A backend that only owes: `mark` (0 — nothing), `flushes`, `refuse`.
    #[derive(Default)]
    struct Debts {
        mark: AtomicU64,
        flushes: AtomicU64,
        refuse: AtomicU64,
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
        fn read(&self, _: NodeId, _: u64, _: &mut [u8]) -> Result<u32, FsError> {
            Err(FsError::NoFile)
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
        fn flush(&mut self) -> Result<(), FsError> {
            self.flushes.fetch_add(1, SeqCst);
            if self.refuse.load(SeqCst) != 0 {
                return Err(FsError::NoSpace);
            }
            self.mark.store(0, SeqCst);
            Ok(())
        }
        fn unsynced(&self) -> Option<u64> {
            Some(self.mark.load(SeqCst)).filter(|&m| m != 0)
        }
    }

    fn watched() -> (Arc<Debts>, Watched) {
        let debts = Arc::new(Debts::default());
        (debts.clone(), Watched::new(crate::shared::cell(Box::new(debts))))
    }

    #[test]
    fn a_quiet_volume_is_flushed_after_a_second() {
        let (debts, mut volume) = watched();
        assert_eq!(volume.turn(Some(10)), (None, None), "nothing owed: no deadline");
        debts.mark.store(1, SeqCst);
        assert_eq!(volume.turn(Some(100)), (Some(1100), None));
        assert_eq!(volume.turn(Some(600)), (Some(1100), None), "an early wake changes nothing");
        assert_eq!(debts.flushes.load(SeqCst), 0);
        assert_eq!(volume.turn(Some(1100)), (None, None));
        assert_eq!(debts.flushes.load(SeqCst), 1);
    }

    #[test]
    fn a_busy_volume_waits_no_longer_than_three_seconds() {
        let (debts, mut volume) = watched();
        let mut now = 0;
        for mark in 1.. {
            debts.mark.store(mark, SeqCst);
            match volume.turn(Some(now)).0 {
                Some(look) => now = look,
                None => break,
            }
        }
        assert_eq!((now, debts.flushes.load(SeqCst)), (3000, 1));
    }

    #[test]
    fn a_refusal_is_told_once_and_tried_again() {
        let (debts, mut volume) = watched();
        debts.refuse.store(1, SeqCst);
        debts.mark.store(1, SeqCst);
        let mut now = 0;
        let mut told = 0;
        for _ in 0..6 {
            let (look, news) = volume.turn(Some(now));
            told += u32::from(news.is_some());
            now = look.expect("still owed");
        }
        assert_eq!((told, debts.flushes.load(SeqCst)), (1, 5));
        debts.refuse.store(0, SeqCst);
        assert_eq!(volume.turn(Some(now)), (None, None));
        // Without a clock nothing waits.
        debts.mark.store(7, SeqCst);
        assert_eq!(volume.turn(None), (None, None));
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
        let first = Job {
            id: 1,
            lane: 0,
            cell: cell.clone(),
            node,
            offset: 0,
            work: Work::Append { src: a.as_ptr(), len: 4, now_ms: 3 },
        };
        let done = first.done();
        assert_eq!(done.result, Ok(4));
        assert_eq!(done.result1, 8, "4 байта на конце 4");

        let second = Job {
            id: 2,
            lane: 0,
            cell: cell.clone(),
            node,
            offset: 0, // якорь не поле задания — решение воркера
            work: Work::Append { src: b.as_ptr(), len: 2, now_ms: 4 },
        };
        let done = second.done();
        assert_eq!(done.result, Ok(2));
        assert_eq!(done.result1, 10, "второй встал ЗА первым");

        let engine = cell.lock();
        let mut back = alloc::vec![0u8; 10];
        assert_eq!(engine.read(node, 0, &mut back), Ok(10));
        assert_eq!(back, b"0123AAAABB"[..10].to_vec());
    }
}
