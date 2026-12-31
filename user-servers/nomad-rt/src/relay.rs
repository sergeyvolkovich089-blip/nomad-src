//! What a program started from this one prints, where this one shows it. The
//! child has no window of its own, and a file of this program's is not its
//! file: it writes into a pipe, and a thread passes the words on.
extern crate alloc as heap;
use self::heap::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use nomad::host::OneOf;
use core::time::Duration;

use crate::{futex, lock::Lock, pipe::{self, Pipe}, thread::NativeThread};

/// A program ends whatever another of its threads does.
pub(crate) const AT_THE_END: Duration = Duration::from_secs(6);

pub(crate) trait Sink: Sync {
    fn put(&self, bytes: &[u8]);
}

/// One pipe for all the children that write to one place.
pub(crate) struct Relay {
    pipe: Lock<Option<Open>>,
    /// How many bytes of it were passed on (it wraps).
    passed: AtomicU32,
    /// The thread is to end ([`Relay::pause`]).
    stop: AtomicBool,
}

struct Open {
    reader: Pipe,
    /// The end the children write to.
    writer: Pipe,
    sink: &'static dyn Sink,
    /// `None` while the program forks.
    thread: Option<NativeThread>,
}

struct Start {
    reader: Pipe,
    relay: &'static Relay,
    sink: &'static dyn Sink,
}

/// The relays in use: the window, a file for each of two streams.
pub(crate) static ALL: OneOf<Lock<[Option<&'static Relay>; 3]>> = OneOf::new(Lock::new([None; 3]));

/// The address a thread starts [`run`] at, aligned as the kernel wants it.
fn entry() -> usize {
    let entry;
    // SAFETY: the code from `2:` on is stepped over here.
    unsafe {
        core::arch::asm!(
            "lea {entry}, [rip + 2f]", "jmp 3f",
            ".p2align 4", "2: xor ebp, ebp", "and rsp, -16", "call {run}", "ud2",
            "3:", entry = out(reg) entry, run = sym run, options(nomem, nostack, preserves_flags),
        );
    }
    entry
}

extern "C" fn run(start: usize) -> ! {
    relay(*unsafe { Box::from_raw(start as *mut Start) });
    crate::exit(0)
}

fn relay(Start { reader, relay, sink }: Start) {
    let mut bytes = [0; 4096];
    while let Ok(n @ 1..) = reader.read_until(&relay.stop, &mut bytes) {
        sink.put(&bytes[..n]);
        relay.passed.fetch_add(n as u32, Ordering::Release);
        futex::futex_wake(&relay.passed);
    }
}

impl Relay {
    pub(crate) const fn new() -> Self {
        Self { pipe: Lock::new(None), passed: AtomicU32::new(0), stop: AtomicBool::new(false) }
    }

    fn start(&'static self, reader: &Pipe, sink: &'static dyn Sink) -> Option<NativeThread> {
        let start = Box::into_raw(Box::new(Start { reader: reader.clone(), relay: self, sink }));
        let thread = unsafe { NativeThread::spawn(64 * 1024, entry(), start as usize) };
        if thread.is_err() {
            drop(unsafe { Box::from_raw(start) });
        }
        thread.ok()
    }

    /// The id of the pipe whose words go to `sink`: always the same one.
    pub(crate) fn pipe(&'static self, sink: &'static dyn Sink) -> Option<u64> {
        self.pipe.with(|pipe| {
            if pipe.is_none() {
                let (reader, writer) = pipe::pipe().ok()?;
                reader.set_shown();
                self.passed.store(0, Ordering::Release);
                let thread = Some(self.start(&reader, sink)?);
                ALL.with(|all| {
                    if !all.iter().flatten().any(|relay| core::ptr::eq(*relay, self)) {
                        all.iter_mut().find(|slot| slot.is_none()).map(|slot| *slot = Some(self));
                    }
                });
                *pipe = Some(Open { reader, writer, sink, thread });
            }
            pipe.as_ref().map(|open| open.writer.id())
        })
    }

    fn drain(&self) {
        let writer = self.pipe.with_for(AT_THE_END, |pipe| pipe.as_ref().map(|open| open.writer.clone()));
        let Some(pipe) = writer.flatten() else { return };
        let end = pipe.written() as u32;
        loop {
            let passed = self.passed.load(Ordering::Acquire);
            if (end.wrapping_sub(passed) as i32) <= 0
                || !futex::futex_wait(&self.passed, passed, Some(AT_THE_END))
            {
                return;
            }
        }
    }

    /// Ends the thread, not the pipe.
    fn pause(&self) {
        self.pipe.with(|pipe| {
            let Some((open, thread)) = pipe.as_mut().and_then(|open| open.thread.take().map(|t| (open, t))) else {
                return;
            };
            self.stop.store(true, Ordering::SeqCst);
            open.reader.nudge();
            if thread.wait_exit().is_ok() {
                // SAFETY: just waited for.
                unsafe { thread.reap() };
            }
            self.stop.store(false, Ordering::SeqCst);
        });
    }

    fn resume(&'static self) {
        self.pipe.with(|pipe| {
            let Some(open) = pipe.as_mut().filter(|open| open.thread.is_none()) else { return };
            open.thread = self.start(&open.reader, open.sink);
            if open.thread.is_none() {
                // Nobody would read: the children's words go to the log.
                *pipe = None;
            }
        });
    }
}

/// Before a fork: the kernel copies a program that has one thread.
pub(crate) fn pause() {
    ALL.with(|all| *all).into_iter().flatten().for_each(Relay::pause);
}

/// After it, in the parent.
pub(crate) fn resume() {
    ALL.with(|all| *all).into_iter().flatten().for_each(Relay::resume);
}

/// # Safety
/// In the child of a fork, which has none of the pipes and threads here.
pub(crate) unsafe fn reset_after_fork() {
    unsafe {
        let all = ALL.with_for(Duration::ZERO, |all| *all).unwrap_or_default();
        ALL.renew([None; 3]);
        for relay in all.into_iter().flatten() {
            relay.pipe.renew(None);
            relay.passed.store(0, Ordering::Release);
        }
    }
}

/// Waits until all that the children wrote so far is in its place.
pub fn drain() {
    let all = ALL.with_for(AT_THE_END, |all| *all).unwrap_or_default();
    all.into_iter().flatten().for_each(Relay::drain);
}
