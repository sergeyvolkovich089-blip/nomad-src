//! authcore — the verified decision core of SRV.Auth (docs/servers.md
//! §13): the AUTH_ABI dispatcher as a pure state machine over
//! fixed-size tables. No allocation, no syscalls, no clock: every
//! fallible kernel effect is either prefetched by the shell into the
//! request's [`Env`] (the credential frame's bounded bytes) or
//! returned as an [`Outcome`] for the shell to interpret (the mint,
//! the revocation ledger). The shell — `srv-auth` — owns the kernel;
//! this crate owns every decision.
//!
//! ## The shape
//!
//! * [`AuthCore::accept`] — a request's first phase: everything
//!   decidable from the request and the prefetch is decided here;
//! * [`Outcome::Mint`] + [`AuthCore::resume`] — the one two-phase
//!   opcode (`BUNDLE_CAP`): the shell performs the mint the core
//!   requested, the core decides from the kernel's verdict before the
//!   next request. Nothing else crosses the seam.
//!
//! ## The invariants (the differential model checker in `model.rs`
//! and the Kani harnesses in `proofs.rs` hold the crate to these)
//!
//! * a session id never repeats (a checked monotonic counter —
//!   exhaustion refuses, it never wraps);
//! * a session-scoped request resolves the id **and** the calling
//!   brand (knowledge of an id is not authority);
//! * the bundle's bound is one frozen fact (the boot source list):
//!   `LOGON`'s reported length and `BUNDLE_CAP`'s bounds check are
//!   the same number by construction, and a mint can never pollute
//!   the list — the shell walks it once, at boot;
//! * every mint is tracked in exactly one live session's ledger (the
//!   per-session budget is checked *before* the mint is requested);
//!   `LOGOFF`, a re-logon and an eviction hand the ledger to the
//!   shell for the best-effort revocation pass;
//! * one session per brand; a fresh brand at capacity never damages
//!   live state (`auto` evicts the stalest auto-bound session — its
//!   semantics are stateless; `logon` refuses);
//! * no panic: every index sits behind a checked resolve, every
//!   arithmetic is checked, every structure is fixed-size.
//!
//! The wire types come from `authabi` (the ABI is pinned); the logon
//! verdict comes from the [`Gate`] seam (the BETA [`FixedStore`], a
//! protected HLFS object later — one seam, no re-plumbing).

#![no_std]

mod fsm;
mod gate;
mod session;

#[cfg(kani)]
mod proofs;
#[cfg(test)]
mod model;

pub use authabi::Mode;
pub use fsm::{AuthCore, Credential, Env, Outcome};
pub use gate::{FixedStore, Gate, GateError, Projection, RecSpec, StoreShape};
pub use session::{Bound, Ledger, LedgerFull, SessionError, SessionRec, SessionTable};

/// The table bounds — the core's whole memory story: every structure
/// is fixed-size, so no request can drive the server's footprint (a
/// bound's refusal is `AUTH_E_NO_MEMORY`/`AUTH_E_REFUSED`, never an
/// abort). The BETA numbers (§13): 64 sessions (one per brand), a
/// 16-mint ledger per session, 16 frozen sources, a 64-byte stored
/// credential, 8 principals.
pub const SESSIONS_MAX: usize = 64;
/// The per-session mint budget (the ledger's fixed width).
pub const LEDGER_MAX: usize = 16;
/// The frozen boot source list's width.
pub const SOURCES_MAX: usize = 16;
/// The stored credential's budget (the gate's; the shell reads at
/// most `CRED_MAX + 1` bytes — a longer presented secret can never
/// match a stored one).
pub const CRED_MAX: usize = 64;
/// The fixed store's width.
pub const PRINCIPALS_MAX: usize = 8;

/// The inline name's padded buffer (15 name bytes + the NUL — the FS
/// path convention; the ABI's `NAME_MAX` discipline).
pub(crate) const NAME_PAD: usize = authabi::NAME_MAX + 1;
