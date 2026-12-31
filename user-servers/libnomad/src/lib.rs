//! libnomad — the Mimoza userspace runtime on the nomad kernel.
//!
//! # What this crate is
//!
//! The Mimoza userspace was born on the old Mimoza kernel's invocation
//! ABI (`SYS_CALL`/`SYS_RETURN` with a ten-register message file, frame
//! capabilities, endpoint parking). The nomad kernel speaks a different
//! world: capability handles `(type << 48) | index`, `IPC_*` channels
//! (Vyukov rings, one word + one cap per message), `MEM_ALLOC`/`MEM_MAP`
//! frame ranges, `TASK_*` program/thread split, sleep handles, worker
//! donation.
//!
//! This crate is the port's foundation, in two layers:
//!
//! * **the vendored mirror** (`abi`, `syscall`, `cap`, `mem`, `sleep`,
//!   `time`, `task`, `task_group`, `ipc`, `urpc`, `dma`, `boot`,
//!   `resproto`, `SysResult`) — a verbatim copy of the kernel's
//!   `userspace/libuserspace` crate. Mirror discipline applies: a change
//!   there is copied here unchanged. The vendored files keep their
//!   original (Russian) documentation precisely because they are
//!   mirrors; translating them would break the discipline.
//! * **the port layer** (`wire`, `session`, `window`, `tranche`, `log`,
//!   `loader`) — new English-documented code that rebuilds the Mimoza
//!   servers' world on nomad primitives:
//!
//!   | old Mimoza concept | nomad realization |
//!   |---|---|
//!   | endpoint + brand | a doorbell channel; the brand is the badge of the client's minted sender cap |
//!   | `SYS_CALL` (10 message registers) | a request frame published into a shared conversation ring + a doorbell send (caps ride the message — the "cap train") |
//!   | `SYS_RETURN` (resume cap) | a reply frame written into the same in-out slot + a doorbell send on the client's reply channel (r0 rides the channel word, reply caps ride the train) |
//!   | `SYS_SEND` (async) | a frame + a doorbell send with the no-reply flag |
//!   | `SYS_WAIT` (single park point) | `ipc_recv` on the doorbell; IRQ lines arrive as notifications through a demux worker (a second context the server starts via [`demux`]) |
//!   | pool cap + `SYS_POOL_ALLOC` + `SYS_MAP` | `MEM_ALLOC` from the seed pool cap + `MEM_MAP` through [`window::WindowManager`] |
//!   | frame cap transfer in message slots | the cap-in-message facility of `IPC_SEND` (`TRANSFER`/`COPY`) |
//!   | `SYS_CAP_ENUM` birthright discovery | the boot tranche ([`tranche`]): the loader bakes the child's caps into one page and passes its VA in `arg0` |
//!   | keeper / fault delivery | `TASK_FAULT_BIND` + `TASK_FAULT_INFO` + `TASK_RESUME` (supervision, step 24) |
//!   | `SYS_LOG` | **kernel gap** — [`log`] is an honest in-process ring; see PORT.md |
//!
//! # The hybrid transport, in one paragraph
//!
//! A "conversation ring" is one frame range mapped into both endpoints
//! (`MEM_ALLOC` by the client, `MEM_MAP` into both address spaces — the
//! kernel's mediator-right pattern). The channel is the doorbell and the
//! capability pipe; the ring is the payload stream. A synchronous call
//! costs two syscalls on the client (`IPC_SEND`, then a blocking
//! `IPC_RECV`) and two on the server — against the old ABI's single
//! trap — and buys zero-copy bulk transfer both ways, batching (one
//! doorbell can drain many published slots), and a cap pipe the old ABI
//! never had. The read/write data plane never copies: client buffers are
//! frame ranges whose caps ride the train and get mapped into the
//! server's window ([`window::WindowManager`]).
//!
//! # Host testability
//!
//! The port layer is written against the same discipline as the rest of
//! the Mimoza userspace: every kernel effect sits behind a seam, and the
//! codecs/rings/tables are pure code tested on the host. The syscall
//! stubs compile everywhere but only run on the target (LSTAR of the
//! nomad kernel).

#![cfg_attr(not(test), no_std)]

// ------ The kernel's own userspace library (no vendored copy) ------

/// The syscall/ABI plane IS `libuserspace` — the kernel tree's crate
/// (`kernel/userspace/libuserspace`), re-exported under the paths the
/// servers already speak. It used to be vendored here byte-for-byte and
/// policed by `tools/mirror-check.sh`; the copy drifted (`cap.rs`,
/// `urpc.rs`) with nothing but a shell gate to catch it, so the mirror is
/// gone. One source of truth, and the mirror discipline shrinks to the
/// three real mirrors the kernel's `scripts/check_c_mirror.py` polices:
/// the kernel's `abi.rs`, `libuserspace`, and `include/nomad.h`.
pub use libuserspace::{
    SysResult, abi, boot, cap, dma, ioport, ipc, mem, random, resproto, resources, sleep, syscall, task, task_group, time,
    urpc,
};

// ---------- The port layer (the Mimoza world on nomad) ----------

pub mod birth;
pub mod caps;
pub mod demux;
pub mod host;
pub mod loader;
pub mod log;
pub mod pad;
pub mod reloc;
pub mod ring;
pub mod server;
pub mod session;
pub mod grow;
pub mod thread;
pub mod tranche;
pub mod tls;
pub mod window;

/// The wire: the message-register file (unchanged Mimoza wire format),
/// the doorbell word, and the conversation ring. Re-exported at the
/// crate root because every server speaks it.
pub mod wire;

/// The old crate name's most-imported item, one hop from the root:
/// servers build and read `MsgRegs` frames.
pub use wire::MsgRegs;

/// The cap vocabulary at the root (the adapters' common imports).
pub use abi::CapKind;
pub use cap::{CapHandle, Rights};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysresult_decodes_kernel_encoding() {
        assert_eq!(SysResult::from_raw(48), SysResult::Ok(48));
        let bad = usize::MAX;
        assert_eq!(SysResult::from_raw(bad), SysResult::Err(1));
        let bad2 = usize::MAX - 1;
        assert_eq!(SysResult::from_raw(bad2), SysResult::Err(2));
    }

    #[test]
    fn positive_values_are_not_errors() {
        let handle = (9usize << 48) | 0;
        assert_eq!(SysResult::from_raw(handle), SysResult::Ok(handle));
    }
}


