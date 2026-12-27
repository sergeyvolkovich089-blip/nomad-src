//! Native standard streams. The birth record selects console, EOF/sink,
//! or a granted pipe. No POSIX descriptors are created.
extern crate alloc as heap;
use self::heap::vec::Vec;
use core::{ptr::null_mut, sync::atomic::{AtomicPtr, Ordering}};
use crate::{exec::Stdio, lock::Lock, pipe::{Error, Pipe}};
#[derive(Clone, Debug)]
pub enum Stream { Default, Null, Pipe(Pipe) }
impl Stream {
    pub fn spec(&self) -> Stdio {
        match self { Self::Default => Stdio::Default, Self::Null => Stdio::Null, Self::Pipe(p) => Stdio::Pipe(p.id()) }
    }
    pub fn read(&self, out: &mut [u8]) -> Result<usize, Error> {
        match self { Self::Pipe(p) => p.read(out), _ => Ok(0) }
    }
    pub fn write(&self, bytes: &[u8]) -> Result<usize, Error> {
        match self {
            Self::Pipe(p) => p.write(bytes),
            Self::Null => Ok(bytes.len()),
            Self::Default => { crate::console_write(bytes); Ok(bytes.len()) }
        }
    }
}
static STDIO: Lock<[Stream; 3]> = Lock::new([Stream::Default, Stream::Default, Stream::Default]);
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

/// Where a program shows its words when its launcher named no place for
/// them. By itself that is the system's log; a program with a window in
/// the shell says so with [`set_console`].
pub struct Console {
    pub show: fn(&[u8]),
    /// The program ends: the last line may lack its newline.
    pub finish: fn(),
}
static CONSOLE: AtomicPtr<Console> = AtomicPtr::new(null_mut());

pub fn set_console(console: &'static Console) {
    CONSOLE.store(core::ptr::from_ref(console).cast_mut(), Ordering::Release);
}

/// Writes to a standard stream of the program.
pub fn print(slot: usize, bytes: &[u8]) -> Result<usize, Error> {
    let stream = get(slot);
    // Only ever a `&'static`.
    match unsafe { CONSOLE.load(Ordering::Acquire).as_ref() } {
        Some(console) if matches!(stream, Stream::Default) => {
            (console.show)(bytes);
            Ok(bytes.len())
        }
        _ => stream.write(bytes),
    }
}

pub(crate) fn finish() {
    if let Some(console) = unsafe { CONSOLE.swap(null_mut(), Ordering::AcqRel).as_ref() } {
        (console.finish)();
    }
}
