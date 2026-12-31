//! Native standard streams. The birth record selects console, EOF/sink,
//! a granted pipe, or a file a POSIX program opened. No POSIX descriptors are
//! created.
extern crate alloc as heap;
use self::heap::{boxed::Box, vec::Vec};
use nomad::host::OneOf;
use core::{ptr::null_mut, sync::atomic::{AtomicPtr, Ordering}, time::Duration};
use nomad::birth::{APPEND, OpenFile, SHARED};
use crate::{exec::Stdio, fs, lock::Lock, pipe::{Error, Pipe}, relay::{Relay, Sink}};
#[derive(Clone, Debug)]
pub enum Stream { Default, Null, Pipe(Pipe), File(&'static File) }

/// A file the launcher opened. srv-fs gave this program's session the same
/// handle; it is open until the program ends.
pub struct File {
    opened: OpenFile,
    /// Where the next byte goes, for all the streams of this file. Of a
    /// shared position ([`SHARED`]), what this program knew last.
    at: Lock<u64>,
    children: Relay,
}

impl core::fmt::Debug for File {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.opened.fmt(f)
    }
}

impl Sink for File {
    fn put(&self, bytes: &[u8]) {
        let _ = self.write(bytes);
    }
}

impl File {
    /// `None`: this program has no such file (its manifest asks for no `fs`).
    fn adopt(opened: OpenFile) -> Option<&'static Self> {
        fs::with(|c| c.call(fs::wire::FS_OP_STAT, opened.handle, 0, true)).ok()?;
        Some(Box::leak(Box::new(Self { opened, at: Lock::new(opened.at), children: Relay::new() })))
    }

    /// Runs an operation at the file's position, which it moves; the second
    /// word is whether to write at the end.
    fn placed<T>(&self, run: impl FnOnce(&mut u64, bool) -> Result<T, Error>) -> Result<T, Error> {
        let word = |op, value| fs::with(|c| c.call(op, self.opened.handle, value, false));
        self.at.with(|at| {
            if self.opened.at != SHARED {
                return run(at, self.opened.append);
            }
            let flags = loop {
                match word(fs::wire::FS_OP_OFD_BEGIN, 0) {
                    Ok(now) => {
                        *at = now.result0;
                        break now.result1;
                    }
                    Err(fs::wire::FS_E_BUSY) => crate::thread::sleep(Duration::from_millis(1)),
                    Err(_) => return Err(Error::Transport),
                }
            };
            let done = run(at, flags & APPEND != 0);
            let _ = word(fs::wire::FS_OP_OFD_END, *at);
            done
        })
    }

    fn read(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.placed(|at, _| {
            let n = fs::with(|c| c.read(self.opened.handle, *at, out)).map_err(|_| Error::Transport)?;
            *at += n as u64;
            Ok(n)
        })
    }

    /// Writes it all: the words of two threads do not mix.
    fn write(&self, bytes: &[u8]) -> Result<usize, Error> {
        self.placed(|at, append| {
            let mut done = 0;
            while done < bytes.len() {
                let wrote = fs::with(|c| c.write(self.opened.handle, *at, &bytes[done..], append));
                match wrote {
                    Ok((n @ 1.., end)) => {
                        done += n;
                        *at = end;
                    }
                    _ if done > 0 => break,
                    _ => return Err(Error::Transport),
                }
            }
            Ok(done)
        })
    }
}
impl Stream {
    /// What a child gets for its stream `slot`, which this stream is to be.
    pub fn spec(&self, slot: usize) -> Stdio {
        match self {
            Self::Default => Stdio::Default,
            Self::Null => Stdio::Null,
            Self::Pipe(p) => Stdio::Pipe(p.id()),
            Self::File(_) if slot == 0 => Stdio::Null,
            // Two positions in one file would write over each other: a child
            // writes through this program.
            Self::File(file) => file.children.pipe(*file).map_or(Stdio::Default, Stdio::Pipe),
        }
    }
    pub fn read(&self, out: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::Pipe(p) => p.read(out),
            Self::File(file) => file.read(out),
            Self::Null => Ok(0),
            Self::Default => Ok(crate::window::read(out)),
        }
    }
    pub fn write(&self, bytes: &[u8]) -> Result<usize, Error> {
        match self {
            Self::Pipe(p) => p.write(bytes),
            Self::File(file) => file.write(bytes),
            Self::Null => Ok(bytes.len()),
            Self::Default => { crate::window::write(bytes); Ok(bytes.len()) }
        }
    }
}
pub(crate) static STDIO: OneOf<Lock<[Stream; 3]>> =
    OneOf::new(Lock::new([Stream::Default, Stream::Default, Stream::Default]));
pub(crate) fn adopt(spec: [Stdio; 3]) -> Result<(), Error> {
    let mut streams = [Stream::Default, Stream::Default, Stream::Default];
    let mut adopted = Vec::new();
    for (slot, s) in spec.into_iter().enumerate() {
        streams[slot] = match s {
            Stdio::Default => Stream::Default,
            Stdio::Null => Stream::Null,
            Stdio::Pipe(id) => {
                let p = Pipe::adopt(id, slot == 0, &adopted)?;
                adopted.push(p.clone());
                Stream::Pipe(p)
            }
            Stdio::File(opened) => {
                let same = streams.iter().find(|s| matches!(s, Stream::File(f) if f.opened.handle == opened.handle));
                match same.cloned().or_else(|| File::adopt(opened).map(Stream::File)) {
                    Some(stream) => stream,
                    None if slot == 0 => Stream::Null,
                    None => Stream::Default,
                }
            }
        };
    }
    STDIO.with(|s| *s = streams);
    Ok(())
}
pub fn get(slot: usize) -> Stream { STDIO.with(|s| s.get(slot).cloned().unwrap_or(Stream::Null)) }
pub fn close(slot: usize) {
    let old = STDIO.with(|s| s.get_mut(slot).map(|s| core::mem::replace(s, Stream::Null)));
    drop(old);
}

/// Takes the pipes on stdin and stdout for words between two programs. What
/// this one prints from now on goes where its errors go.
pub fn take() -> Option<(Pipe, Pipe)> {
    let (taken, _old) = STDIO.with(|s| {
        let (Stream::Pipe(input), Stream::Pipe(output)) = (&s[0], &s[1]) else { return None };
        let taken = (input.clone(), output.clone());
        let now = [Stream::Null, s[2].clone(), s[2].clone()];
        Some((taken, core::mem::replace(s, now)))
    })?;
    Some(taken)
}

/// The streams of a child: where it would have no place for its words, this
/// program passes them on.
pub(crate) fn lend(mut streams: [Stdio; 3]) -> [Stdio; 3] {
    let mute = |s: &Stdio| matches!(s, Stdio::Default);
    if streams[1..].iter().any(mute) {
        if let Some(id) = crate::window::children_pipe() {
            streams[1..].iter_mut().filter(|s| mute(s)).for_each(|s| *s = Stdio::Pipe(id));
        }
    }
    streams
}

/// Where a program shows its words itself when its launcher named no place
/// for them; without [`set_console`] that is [`crate::window`].
pub struct Console {
    pub show: fn(&[u8]),
    /// The program ends: the last line may lack its newline.
    pub finish: fn(),
}
pub(crate) static CONSOLE: OneOf<AtomicPtr<Console>> = OneOf::new(AtomicPtr::new(null_mut()));

pub fn set_console(console: &'static Console) {
    CONSOLE.store(core::ptr::from_ref(console).cast_mut(), Ordering::Release);
}

pub(crate) fn hooked() -> bool {
    !CONSOLE.load(Ordering::Acquire).is_null()
}

/// Shows words that have no other place.
pub(crate) fn show(bytes: &[u8]) {
    // Only ever a `&'static`.
    match unsafe { CONSOLE.load(Ordering::Acquire).as_ref() } {
        Some(console) => (console.show)(bytes),
        None => crate::window::write(bytes),
    }
}

/// Writes to a standard stream of the program.
pub fn print(slot: usize, bytes: &[u8]) -> Result<usize, Error> {
    match get(slot) {
        Stream::Default => {
            show(bytes);
            Ok(bytes.len())
        }
        stream => stream.write(bytes),
    }
}

/// The program ends: what it printed is shown, an unfinished line too.
pub(crate) fn finish() {
    crate::relay::drain();
    if let Some(console) = unsafe { CONSOLE.swap(null_mut(), Ordering::AcqRel).as_ref() } {
        (console.finish)();
    }
    crate::window::finish();
}
