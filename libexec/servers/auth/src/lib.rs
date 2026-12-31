//! srv-auth — the shell of SRV.Auth (docs/servers.md §13): the
//! kernel-facing half. The decisions live in `authcore` (the pure,
//! allocation-free, kernel-free core — the verified crate); this
//! crate owns the birthright wiring, the boot source walk (the
//! bundle's frozen fact — enumerated once, never re-walked), the
//! bounded credential-frame read, the mint/revocation interpreter
//! and the run loop. The wire ABI (`authabi`) is untouched.
//!
//! ## The run loop (the nomad port)
//!
//! One park point on the service **doorbell** (the boot tranche's
//! `ROLE_DOORBELL`, parked by the shared [`nomad::server::ServerLoop`]
//! inside [`run`]): request frames arrive over the session rings, the
//! dispatcher's verdict rides the session's reply lane. No lines, no
//! watches — the doorbell is the whole world.
//!
//! ## Exit codes (the supervisor's vocabulary)
//!
//! | code | why |
//! |---|---|
//! | 1 | the birthright contract was violated (a cap is missing, the
//!   facts or the store's shapes refuse) |
//! | 2 | the facts' mode names an unknown world (the closed
//!   dictionary's refusal) |
//! | 3 | a kernel effect refused (the module window's map) |
//! | 4+ | the loop's raw exit word (the endpoint died; the
//!   supervisor's cue) |
//! | 8 | a panic (the fail-fast fault; the boot log carries the
//!   message) |

#![no_std]

pub mod authr;
pub mod authrem;
pub mod boot;
pub mod crypto;
pub mod kdc;
pub mod kdcref;
pub mod netpool;
/// The post-quantum wing: ML-KEM-768 (FIPS 203), in-tree, no_std,
/// host-verified against the RustCrypto `ml-kem` crate (the PQ
/// round's source of truth — AUTH-REMOTE-DESIGN §8).
pub mod pq;
pub mod remote;
pub mod run;
pub mod sso;
pub mod fsstore;
pub mod audit;
pub mod proposals;
pub mod userdb;
pub mod userplane;

/// The `auth.*` facts reader. The bootcfg crate has been `no_std` since
/// iteration 2 — the old host-only gate was a stale comment, lifted by
/// the remote round (BRIEF-5 §2): the reader compiles for the target
/// too, and the boot bin reads the `ROLE_CONFIG` window on every build.
pub mod vars;
