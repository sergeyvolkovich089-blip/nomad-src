//! What an open file does: the interface behind a descriptor, one
//! implementation per kind of file.
//!
//! [`crate::table::OpenFile`] holds what every kind shares (the access
//! mode, the flags, the cursor) and the [`FileOps`] of its own kind. A
//! kind keeps what belongs to it in itself (a pipe end holds its ring);
//! what belongs to the process reaches it through [`Cx`].
//!
//! The kinds move here from [`crate::table::Plane`] one at a time
//! (ROADMAP B.4, step 2b). Moved so far: the wells
//! ([`crate::devfs::Well`]) and the pipe ends ([`crate::pipe`]).

use crate::devfs::WeakEntropy;
use crate::errno::Errno;
use crate::planes::Planes;
use crate::stat::Stat;
use crate::table::OpenFile;
use core::fmt::Debug;

/// The process's side of one operation.
pub struct Cx<'a> {
    pub planes: &'a mut dyn Planes,
    /// The host fakes' random well ([`Cx::random`]).
    pub entropy: &'a mut WeakEntropy,
    /// A signal handler ran on the way into this call.
    pub interrupted: bool,
}

impl Cx<'_> {
    /// The refusal of an operation with nothing to do yet: `EINTR` when
    /// a handler ran on the way in, `EAGAIN` otherwise.
    pub fn would_block(&self) -> Errno {
        if self.interrupted { Errno::Intr } else { Errno::Again }
    }

    /// Fills `buf` from the kernel CSPRNG. An unseeded generator
    /// refuses `EAGAIN` — never a weaker stand-in. Only a plane with no
    /// generator at all (`NoSys`: the host fakes) uses the
    /// deterministic test well.
    pub fn random(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
        match self.planes.random(buf) {
            Err(Errno::NoSys) => {
                self.entropy.fill(buf);
                Ok(())
            }
            r => r,
        }
    }
}

/// `poll(2)`'s view of a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ready {
    pub read: bool,
    pub write: bool,
    /// The other side is gone (`POLLHUP`).
    pub hup: bool,
    /// Writing can only fail (`POLLERR`).
    pub err: bool,
}

/// One kind of open file.
///
/// The caller has already checked the descriptor and its access mode.
/// Every method takes `&self`: descriptors share the object. The last
/// descriptor's close drops it.
pub trait FileOps: Debug {
    /// `read(2)`; `0` is the end of the file.
    fn read(&self, file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno>;

    /// `write(2)`; a partial count is legal.
    fn write(&self, file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno>;

    /// `fstat(2)`.
    fn stat(&self) -> Stat;

    /// `poll(2)`: the state right now, without waiting.
    fn poll(&self) -> Ready;

    /// The `PLANE_*` word ([`crate::task`]) a spawned child reopens
    /// this file by; `None` — it does not leave the process.
    fn inherit_word(&self) -> Option<u8> {
        None
    }

    /// `fpathconf(_PC_PIPE_BUF)`; `None` — not a pipe.
    fn pipe_buf(&self) -> Option<usize> {
        None
    }
}
