#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]

//! # klsm — Lock-free k-LSM relaxed priority queue
//!
//! A Rust implementation of the relaxed concurrent priority queue from
//! *"The Lock-free k-LSM Relaxed Priority Queue"* by Martin Wimmer, Jakob
//! Gruber, Jesper Larsson Träff and Philippas Tsigas (arXiv:1503.05698,
//! poster at PPoPP'15).
//!
//! The queue is built from a logarithmic number of sorted arrays ("blocks"),
//! in the style of log-structured merge-trees (LSM).  It consists of two
//! cooperating components:
//!
//! * a **shared k-LSM** (`SharedKlsm`): a copy-on-write array of blocks
//!   published through a single compare-and-swapped pointer.  `delete_min`
//!   may return any of the `k+1` smallest keys (uniform random choice among
//!   them, with fallback to the block minimum), which removes the inherent
//!   delete-min bottleneck;
//! * a **distributed LSM** (`DistLsm`): one thread-local LSM per thread
//!   that batches up to `k` insertions before publishing a sorted block to
//!   the shared k-LSM ("insert relaxation"), plus non-destructive *spying*
//!   into the LSM of a random victim thread.
//!
//! Combined guarantees (Section 5 of the paper):
//!
//! * *structural ρ-relaxation* with ρ = T·k: every returned key is one of
//!   the ρ+1 smallest keys present at the linearization point;
//! * *local ordering semantics*: keys inserted and deleted by the same
//!   thread are always returned in order (implemented with 64-bit Bloom
//!   filters per block, as in the paper's production implementation);
//! * *lock-free progress*: some operation always finishes.
//!
//! Memory is reclaimed with epoch-based reclamation (EBR) — the Rust
//! equivalent of the wait-free reuse scheme referenced in §4.4 of the paper —
//! and items use a generation counter to be ABA-safe.
//!
//! # Keys and payloads
//!
//! Keys are primitive integers, accepted through the sealed [`Key`] trait
//! (`u8`–`u128`, `usize`, `i8`–`i128`, `isize`; default `u64`).  Keys stay
//! `Copy`, so merges and pivot scans remain cheap; `K::MAX` is reserved as
//! the empty-scan sentinel.  Each item also carries an arbitrary payload
//! `T` (default `()` for a key-only queue): [`Handle::insert_with`] /
//! [`Handle::delete_min_with`] return `(K, T)` pairs.  The payload is
//! moved out exactly once, by the thread that wins the deletion CAS;
//! `T: Send` is required for cross-thread use, `Clone` is not.  The
//! key-only API ([`Handle::insert`] / [`Handle::delete_min`]) remains
//! available for `T = ()`.  Deque-style names [`Handle::pop_front`] /
//! [`Handle::pop_front_with`] alias delete-min; [`Handle::pop_tail`] /
//! [`Handle::pop_tail_with`] are the relaxed delete-max (one of the ρ+1
//! largest keys).
//!
//! The crate is `no_std` + `alloc` by default (enable the `std` feature for
//! the thread-registry based on `std::thread`; both configurations expose
//! the identical core API).

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod bench_support;
pub mod block;
pub mod block_array;
pub mod dist;
pub mod ebr;
pub mod item;
pub mod klsm;

pub mod shared;

pub use block::{Block, MAX_LEVEL};
pub use block_array::BlockArray;
pub use dist::DistLsm;
pub use item::{Item, Key};
pub use klsm::{Handle, Klsm};
pub use shared::SharedKlsm;
