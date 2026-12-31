//! The jobs: what waits, what runs, and how the last ones ended.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use pkgabi::*;

use crate::worker::{Order, Progress, Work, changes};

/// Jobs not over yet, of all clients; the reading ones leave room for the rest.
const OPEN_MAX: usize = 32;
const OPEN_READING_MAX: usize = 16;
const OPEN_PER_CLIENT: usize = 4;
/// Jobs that are over and still known.
const HISTORY: usize = 32;
const HISTORY_PER_CLIENT: usize = 8;

/// The owner of the jobs the server gives itself.
pub(crate) const NOBODY: u64 = 0;

pub(crate) struct Job {
    pub id: u64,
    pub owner: u64,
    pub kind: u64,
    pub state: u64,
    pub seq: u64,
    pub value: u64,
    pub status: u64,
    pub text: String,
    /// Until it is handed over.
    work: Option<Work>,
    /// The sender of the client's FS session, until it is over.
    fs: u64,
}

impl Job {
    pub fn over(&self) -> bool {
        self.state >= PKG_STATE_DONE
    }

    pub fn end(&mut self, state: u64, status: u64) {
        self.state = state;
        self.status = status;
        self.seq += 1;
        self.work = None;
        self.fs = VOID_CAP;
    }

    pub fn info(&self, badge: u64, progress: &Progress) -> JobInfo {
        let running = self.state == PKG_STATE_RUNNING;
        let (phase, done, total) = if running { progress.now() } else { Default::default() };
        JobInfo {
            id: self.id,
            seq: self.seq,
            kind: self.kind,
            state: self.state,
            phase: phase as u64,
            done,
            total,
            status: self.status,
            value: self.value,
            flags: if self.owner == badge { PKG_JOB_MINE } else { 0 },
        }
    }
}

pub(crate) struct Jobs {
    /// By number.
    list: VecDeque<Job>,
    /// Those that are over, `(id, owner)`, in the order they ended.
    past: Vec<(u64, u64)>,
    next: u64,
}

impl Jobs {
    /// `epoch` differs between two lives of the server: a number from an
    /// earlier one names nothing.
    pub fn new(epoch: u32) -> Self {
        Self { list: VecDeque::new(), past: Vec::new(), next: u64::from(epoch) << 32 | 1 }
    }

    /// Whether `owner` may add a job.
    pub fn room(&self, owner: u64, changes: bool) -> Result<(), u64> {
        let open = self.list.iter().filter(|j| !j.over());
        let own = open.clone().filter(|j| j.owner == owner).count();
        let max = if changes { OPEN_MAX } else { OPEN_READING_MAX };
        if owner != NOBODY && (own >= OPEN_PER_CLIENT || open.count() >= max) {
            return Err(PKG_E_FULL);
        }
        Ok(())
    }

    pub fn add(&mut self, owner: u64, work: Work, fs: u64) -> Result<u64, u64> {
        let kind = work.kind();
        self.room(owner, changes(kind))?;
        let id = self.next;
        self.next += 1;
        self.list.push_back(Job {
            id,
            owner,
            kind,
            state: PKG_STATE_QUEUED,
            seq: 1,
            value: 0,
            status: PKG_OK,
            text: String::new(),
            work: Some(work),
            fs,
        });
        Ok(id)
    }

    pub fn get(&self, id: u64) -> Option<&Job> {
        self.list.iter().find(|j| j.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut Job> {
        self.list.iter_mut().find(|j| j.id == id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Job> {
        self.list.iter()
    }

    pub fn running(&mut self) -> Option<&mut Job> {
        self.list.iter_mut().find(|j| j.state == PKG_STATE_RUNNING)
    }

    /// The next one to run, if none does: those that change something first.
    pub fn next_order(&mut self) -> Option<Order> {
        if self.running().is_some() {
            return None;
        }
        let waits = |j: &Job| j.state == PKG_STATE_QUEUED;
        let at = self
            .list
            .iter()
            .position(|j| waits(j) && changes(j.kind))
            .or_else(|| self.list.iter().position(waits))?;
        let job = &mut self.list[at];
        let work = job.work.take()?;
        job.state = PKG_STATE_RUNNING;
        job.seq += 1;
        Some(Order { job: job.id, work, fs: job.fs })
    }

    pub fn need_fs(&self, fs: u64) -> bool {
        self.list.iter().any(|j| j.fs == fs)
    }

    /// The job `id` has just ended. Too many that ended before it: forgets the
    /// first of its own client, or of all.
    pub fn ended(&mut self, id: u64) {
        let Some(owner) = self.get(id).map(|j| j.owner) else { return };
        self.past.push((id, owner));
        let first = if self.past.iter().filter(|(_, other)| *other == owner).count() > HISTORY_PER_CLIENT {
            self.past.iter().position(|(_, other)| *other == owner)
        } else {
            (self.past.len() > HISTORY).then_some(0)
        };
        if let Some(at) = first {
            let (old, _) = self.past.remove(at);
            self.list.retain(|j| j.id != old);
        }
    }
}
