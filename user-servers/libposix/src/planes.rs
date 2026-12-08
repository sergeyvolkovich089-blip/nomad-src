//! The planes bundle — one generic parameter carrying every service
//! plane libposix speaks beyond srv-fs, the same seam discipline the
//! [`Console`](crate::stdio::Console) plane rides: the api layer
//! takes `Posix<V, C, P>`, the battery drives a fake P, the target
//! the real adapters ([`crate::real`]'s `RealPlanes`: the dev door's
//! session, the claimed-stream factory, the clock, the sleeper, the
//! net door's session, the task subset, and — the v11 word — the
//! memory plane: the kernel's own MEM verbs behind
//! [`crate::mem::MemPlane`], the mmap/brk/malloc round's lever).
//!
//! Why one parameter and not six: the planes are born together (one
//! composition root, one init word), and the fake twins are one
//! struct in the battery — the same reason `Posix`'s console is one
//! `C` and not `Cin Cout`.

use crate::devfs::DevRegistry;
use crate::errno::Errno;
use crate::mem::MemPlane;
use crate::netsock::NetPlane;
use crate::task::TaskPlane;
use crate::thread::ThreadPlane;
use crate::time::{Clock, Sleeper};
use crate::tty::StreamSession;
use alloc::boxed::Box;

/// The service planes — everything the POSIX surface reaches that is
/// not the file server and not the stdio trio. One trait, one
/// parameter, the whole boundary.
pub trait Planes {
    /// The device registry door (devabi): the ENUM snapshot's and
    /// the claims' own plane.
    fn dev(&mut self) -> &mut dyn DevRegistry;

    /// The claimed-stream factory: one [`StreamSession`] over a
    /// claimed service cap (the GIO-stream dialect — `/dev`'s device
    /// nodes' own byte plane).
    fn stream(&mut self, service_cap: u64) -> Result<Box<dyn StreamSession>, Errno>;

    /// The clock (the kernel's TIME_NOW scale).
    fn clock(&mut self) -> &mut dyn Clock;

    /// The sleeper (the kernel's SLEEP_WAIT park point).
    fn sleeper(&mut self) -> &mut dyn Sleeper;

    /// The datagram-socket plane (srv-net's door), when the tranche
    /// granted it — `None` is the honest word (no net grant: every
    /// socket word refuses `ENODEV`-shaped `EIO` through the api).
    fn net(&mut self) -> Option<&mut dyn NetPlane>;

    /// The task plane (the process subset).
    fn task(&mut self) -> &mut dyn TaskPlane;

    /// The memory plane (the v11 word): the kernel's MEM verbs —
    /// `MEM_ALLOC`/`MEM_MAP`/`MEM_UNMAP`/`MEM_PROTECT` and the
    /// frames' `CAP_DESTROY_OWNED` road home — behind one seam the
    /// mmap/brk/malloc row rides. Every process owns its birthright
    /// pool and self-AS caps, so there is no `None` word here (the
    /// net door's own honesty — the memory verbs are never a grant
    /// that can be missing).
    fn mem(&mut self) -> &mut dyn MemPlane;

    /// The thread plane (the threads round, D): the kernel's own
    /// thread words — `TASK_CTX_CREATE`/`TASK_TLS`/`TASK_CTX_REGS`/
    /// `TASK_START`, the join's `TASK_EXIT_BIND` park, and the
    /// `FUTEX_WAIT`/`WAKE` pair — behind one seam the `pthread_*`
    /// row rides. The main thread's word is the standing fake (a
    /// zero `self_tls`, the spawn refusing — the no-thread world
    /// until the first creation), never `None`: the plane IS, the
    /// threads are the caller's word.
    fn thread(&mut self) -> &mut dyn ThreadPlane;

    /// The kernel CSPRNG (`SYS_RANDOM`, 2026-12-08): fill `out` with
    /// cryptographic bytes. `Err(Again)` — the generator is not yet
    /// seeded (no CPU source and no virtio-rng yet); the caller must
    /// NOT fall back to anything weaker. The default `Err(NoSys)` is
    /// the host fakes' word only: the api then uses its deterministic
    /// test well, which no target plane ever reaches.
    fn random(&mut self, _out: &mut [u8]) -> Result<(), Errno> {
        Err(Errno::NoSys)
    }
}
