//! SRV.FS — the file server (docs/fs-abi-v2.md, docs/servers.md §4).
//!
//! This crate is the VFS logic pulled out of nvfs (the Plan 9-shaped
//! prototype) and re-based on Mimoza seams — *the logic*, not the wire:
//! nvfs's transport contract (bytes in, bytes out, no threads, no
//! timers, time injected) maps exactly onto this system's discipline
//! (the entry loop over the invocation funnel; `now_ms` from the
//! srv-timer clock at the loop's discretion).
//!
//! What came over from nvfs, and where it landed:
//!
//! - the **arena tree** (`ramfs.rs`, from nvfs's `RamFs`) — re-based
//!   from path arguments to [`backend::NodeId`] handles: names are the
//!   directories' business (the parent's children map), the walk hands
//!   out node ids;
//! - the **bind table** (`namespace.rs`, from nvfs's `Namespace`) —
//!   longest-prefix resolve, per-brand; the "connection index" became
//!   the backend index: the namespace *is* the mount table, and a walk
//!   step whose winning binding changes hands the handle to that
//!   binding's backing (Plan 9 mounts without a kernel VFS);
//! - the **session/fid state machine** (`server.rs`, from nvfs's
//!   `FileServer`) — per-brand sessions (the cap's brand replaces the
//!   ed25519 ticket: locally the mint *is* the ticket office, the
//!   network face will re-derive rights from tickets), the rights mask
//!   per session, server-allocated handles born open (FS_ABI v1
//!   collapsed 9P's TOpen into OPEN; WALK/CREATE follow it);
//! - nvfs's **qid discipline** — qid = (kind, version) in the
//!   registers via `fs::pack_qid`, full identity via STAT — and its
//!   honest limits: walk-time qids are walk-time snapshots (refresh
//!   via STAT). The v3 round closed the two RamFs defects the v2
//!   docs carried as honesty notes: **slots are reclaimed** (a
//!   free-list with per-slot generation words — a stale Fid's
//!   `(node, generation)` pair reads dead through `validate`, never
//!   aliasing the new tenant) and **idents are cached** (content
//!   hashes and directory Merkle roots recomputed lazily, ancestors
//!   invalidated on write — a clean stat is O(1), not O(subtree)).
//!   The open-reference layer (`Vfs::open_refs`) gives the tree its
//!   POSIX unlink semantics: REMOVE detaches the name, open handles
//!   pin the payload, the slot is reclaimed at the last close.
//!
//! The v3 primitives (fs-abi-v2.md §11): OPENAT, RENAME, TRUNCATE,
//! DUP, FSYNC, STATVFS and symlinks (kind 2, `name\0target` CREATE
//! frames, depth-capped resolution).
//!
//! What did *not* come over: the crypto, the framing, the daemons —
//! the kernel's capability machinery replaces the entire channel
//! binding/ticket layer locally (a brand is both the ticket and the
//! channel binding in one mint), and `shared/fs` owns the wire.
//!
//! ## The entry loop is here
//!
//! `serve.rs` is the FS_ABI dispatcher over the nomad ring transport
//! (the [`nomad::server::ServerLoop`] entry plane: the request rides
//! the session's conversation ring, the reply overwrites the request's
//! in-out slot) — the frame plumbing (names, paths, stat frames, batch
//! stepping), the READ_WINDOW materialization, the async completion
//! sends, and the run loop (`FsServer::run`). `transport.rs` is the
//! kernel seam (the real adapter — `MEM_ALLOC`/`MEM_MAP`/`MEM_UNMAP`,
//! `CAP_MINT` window grants whose span rides the reply words, the
//! timer dialogue over a connected session — and the host fake the
//! whole dispatcher is tested through); `heap.rs` is the pool-backed
//! bump; `constfs.rs` is the zero-copy module backing (the loader's
//! window grants serve the boot files' own pages — READ's mode-1
//! sub-windows and READ_WINDOW's mints); `main.rs` (the `boot`
//! feature's binary) is the composition root: the birthright tranche
//! (roles: self-AS, pool, doorbell, the timer and GIO connects, the
//! config and module windows — geometry = the tranche's aux words),
//! the permanent module-window mappings, and the mode-1 read-only
//! gate — the ConstFS decision, fs-abi-v2.md §9.
//!
//! The crate stays host-testable end to end: the dispatcher is
//! transport-free below the seam, so the whole server behavior runs as
//! host tests over the fake kernel.
//! The open seams (fs-abi-v2.md §9): the disk backing (mode 2) and
//! its cache/eviction, the Init wiring (the mint-time rights and the
//! srv-timer clock), the network face.

#![no_std]
extern crate alloc;

pub mod backend;
pub mod constfs;
pub mod contents;
#[cfg(test)]
mod content_tests;
pub mod disk;
mod guards;
#[cfg(test)]
mod guard_tests;
pub mod hadris_backend;
pub mod heap;
pub mod hlfs_backend;
pub mod lanes;
pub mod locks;
pub mod install;
#[cfg(test)]
mod install_tests;
pub mod media;
pub mod mounts;
pub mod namespace;
#[cfg(test)]
mod past_tests;
pub mod ramfs;
pub mod serve;
pub mod server;
pub mod shared;
pub mod sync;
pub mod transport;
