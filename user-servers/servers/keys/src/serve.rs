//! The keys core as a [`nomad::server::Handler`]. The front thread
//! (the loop) reads the client's frames and answers the quick words;
//! a verification becomes a [`Job`] for a worker lane and its reply is
//! deferred (`Reply::Deferred`): the client stays parked, the loop
//! serves everyone else, and the worker's completion wakes the loop
//! through an IRQ word on its own doorbell (the same plane `srv-fs`
//! uses for its media workers).

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::core::{Clock, Done, Frames, Job, Keys, Prepared};
use keysabi::VOID_CAP;
use nomad::server::{Handler, Reply, ReplyToken};

/// The workers, as the front sees them.
pub trait Lanes {
    /// Queues a job. `Err` hands it back (the queue is full): the
    /// front runs it itself.
    fn submit(&mut self, job: Job) -> Result<(), Job>;
    /// A finished job, if any.
    fn take(&mut self) -> Option<Done>;
}

pub struct KeysHandler<'a, F: Frames, C: Clock> {
    pub keys: &'a mut Keys<F, C>,
    lanes: Option<Box<dyn Lanes>>,
    /// Jobs on a worker: the reply token each waits for.
    pending: Vec<(u64, ReplyToken)>,
}

impl<'a, F: Frames, C: Clock> KeysHandler<'a, F, C> {
    pub fn new(keys: &'a mut Keys<F, C>, lanes: Option<Box<dyn Lanes>>) -> Self {
        KeysHandler { keys, lanes, pending: Vec::new() }
    }

    /// Jobs on a worker right now (tests, diagnostics).
    pub fn pending(&self) -> usize {
        self.pending.len()
    }
}

fn reply(done: Done) -> Reply {
    Reply::Sync { r0: 0, data: done.answer.data, caps: [VOID_CAP; 4] }
}

/// The stand's crash test (`perm.crashtest_ms`): the `TIME_BOOT` tick
/// from which the next request faults; 0 = never. Set by `main` only
/// when this instance started before it, so a restart is immune.
pub static CRASH_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn crash_test() {
    let at = CRASH_AT.load(core::sync::atomic::Ordering::Relaxed);
    if at == 0 {
        return;
    }
    if let nomad::SysResult::Ok(now) = nomad::time::time_boot()
        && now as u64 >= at
    {
        nomad::log::log(b"keys: crash test - faulting now");
        // SAFETY: none — the deliberate fault is the test.
        unsafe { core::ptr::null_mut::<u64>().write_volatile(0) };
    }
}

impl<F: Frames, C: Clock> Handler for KeysHandler<'_, F, C> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        crash_test();
        let answer = self.keys.serve(badge, data, caps);
        Reply::Sync { r0: 0, data: answer.data, caps: [VOID_CAP; 4] }
    }

    fn request_token(&mut self, token: ReplyToken, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        crash_test();
        let prepared = self.keys.prepare(badge, data, caps);
        self.keys.flush_events();
        match prepared {
            Prepared::Done(a) => Reply::Sync { r0: 0, data: a.data, caps: [VOID_CAP; 4] },
            Prepared::Job(job) => {
                let id = job.id;
                let job = match self.lanes.as_mut() {
                    Some(lanes) => match lanes.submit(job) {
                        Ok(()) => {
                            self.pending.push((id, token));
                            return Reply::Deferred;
                        }
                        Err(job) => job, // a full queue: the front does it
                    },
                    None => job,
                };
                reply(job.run())
            }
        }
    }

    fn take_completed(&mut self) -> Option<(ReplyToken, Reply)> {
        let done = self.lanes.as_mut()?.take()?;
        let at = self.pending.iter().position(|(id, _)| *id == done.id)?;
        let (_, token) = self.pending.remove(at);
        Some((token, reply(done)))
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // Nobody reads a NOTIFY's answer; the core drops its caps.
        let _ = self.keys.serve(badge, data, caps);
    }

    fn disconnected(&mut self, badge: u64) {
        self.keys.disconnected(badge);
    }
}

/// The run loop over the tranche's doorbell and self-AS. `start_lanes`
/// returns the workers (it mints their wake-up sender from the tranche's
/// door mint), or `None` to verify on the front. Returns the loop's
/// error word as the exit code. **Runs only on the nomad target.**
pub fn run<F: Frames, C: Clock>(
    keys: &mut Keys<F, C>,
    doorbell: nomad::cap::CapHandle,
    as_cap: nomad::cap::CapHandle,
    start_lanes: impl FnOnce() -> Option<Box<dyn Lanes>>,
) -> u32 {
    let mut server = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(server) => server,
        Err(e) => return loop_exit(e),
    };
    let lanes = start_lanes();
    loop_exit(server.run(&mut KeysHandler::new(keys, lanes)))
}

fn loop_exit(e: nomad::server::LoopError) -> u32 {
    match e {
        nomad::server::LoopError::Kernel(c) => 0x100 + c,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    }
}
