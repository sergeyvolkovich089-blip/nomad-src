//! What a program started from this one prints, where this one shows it. The
//! child has no window of its own, and a file of this program's is not its
//! file: it writes into a pipe, and a thread passes the words on.
extern crate alloc as heap;
use self::heap::boxed::Box;
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;

use crate::{futex, lock::Lock, pipe::{self, Pipe}, thread::NativeThread};

/// A program ends whatever another of its threads does.
pub(crate) const AT_THE_END: Duration = Duration::from_secs(6);

pub(crate) trait Sink: Sync {
    fn put(&self, bytes: &[u8]);
}

/// One pipe for all the children that write to one place.
pub(crate) struct Relay {
    /// The end the children write to.
    end: Lock<Option<Pipe>>,
    /// How many bytes of it were passed on (it wraps).
    passed: AtomicU32,
}

struct Start {
    reader: Pipe,
    relay: &'static Relay,
    sink: &'static dyn Sink,
}

/// The relays in use: the window, a file for each of two streams.
static ALL: Lock<[Option<&'static Relay>; 3]> = Lock::new([None; 3]);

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
    let Start { reader, relay, sink } = *unsafe { Box::from_raw(start as *mut Start) };
    let mut bytes = [0; 4096];
    while let Ok(n @ 1..) = reader.read(&mut bytes) {
        sink.put(&bytes[..n]);
        relay.passed.fetch_add(n as u32, Ordering::Release);
        futex::futex_wake(&relay.passed);
    }
    crate::exit(0)
}

impl Relay {
    pub(crate) const fn new() -> Self {
        Self { end: Lock::new(None), passed: AtomicU32::new(0) }
    }

    /// The id of the pipe whose words go to `sink`: always the same one.
    pub(crate) fn pipe(&'static self, sink: &'static dyn Sink) -> Option<u64> {
        self.end.with(|end| {
            if end.is_none() {
                let (reader, writer) = pipe::pipe().ok()?;
                reader.set_shown();
                let start = Box::into_raw(Box::new(Start { reader, relay: self, sink }));
                if unsafe { NativeThread::spawn(64 * 1024, entry(), start as usize) }.is_err() {
                    drop(unsafe { Box::from_raw(start) });
                    return None;
                }
                ALL.with(|all| all.iter_mut().find(|slot| slot.is_none()).map(|slot| *slot = Some(self)));
                *end = Some(writer);
            }
            end.as_ref().map(Pipe::id)
        })
    }

    fn drain(&self) {
        let Some(pipe) = self.end.with_for(AT_THE_END, |end| end.clone()).flatten() else { return };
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
}

/// Waits until all that the children wrote so far is in its place.
pub fn drain() {
    let all = ALL.with_for(AT_THE_END, |all| *all).unwrap_or_default();
    all.into_iter().flatten().for_each(Relay::drain);
}
