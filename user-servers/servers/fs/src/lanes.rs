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

/// The workers, as the front sees them.
pub trait Lanes {
    /// Queues `job` on its lane; `Err` hands it back (a full queue: the
    /// front runs it itself).
    fn submit(&mut self, job: Job) -> Result<(), Job>;
    /// A finished job, if any.
    fn take(&mut self) -> Option<Done>;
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

    fn wait(&mut self) {
        self.run_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Kind;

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
