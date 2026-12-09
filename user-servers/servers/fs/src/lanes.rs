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

/// A finished job: its id and the count moved (or the FS status).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub id: u64,
    pub result: Result<u32, u64>,
}

impl Job {
    /// The transfer. Each engine call takes the volume's lock for itself.
    pub fn run(&self) -> Result<u32, u64> {
        let status = |e: crate::backend::FsError| e.status();
        match self.work {
            Work::Read { dst, len, fill } => {
                // SAFETY: `[dst, dst + len)` is mapped writable and
                // reserved for this job (the type's contract).
                let out = unsafe { core::slice::from_raw_parts_mut(dst, len) };
                if !fill {
                    return self.cell.lock().read(self.node, self.offset, out).map_err(status);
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
                u32::try_from(done).map_err(|_| fs::FS_E_BOUNDS)
            }
            Work::Write { src, len, now_ms } => {
                // SAFETY: as above, readable.
                let data = unsafe { core::slice::from_raw_parts(src, len) };
                self.cell.lock().write(self.node, self.offset, data, now_ms).map_err(status)
            }
        }
    }

    pub fn done(&self) -> Done {
        Done { id: self.id, result: self.run() }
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
