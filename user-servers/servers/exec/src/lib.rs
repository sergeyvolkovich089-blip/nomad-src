//! SRV.Exec — the application loader (docs/servers.md §14, the
//! iter-14 **loader split**): the server that raises an application
//! under the pure-capability ceiling. Everything the old monolith
//! did that was *loading* lives here; the authorization decision
//! (the detached-signature gate, the key custody) stayed in SRV.Perm
//! and is consulted per launch over the `GateOracle` seam.
//!
//! * [`manifest`] — the app manifest's fail-closed parser (the
//!   sidecar's text half: `<app name="…"><grant service="…"/>…`) and
//!   the sidecar split (the text plus the 64-byte signature tail);
//! * [`cache`] — the programs kept in memory between launches;
//! * [`policy`] — the grant plan (the manifest ∩ the conveyed caps);
//! * [`registry`] — the per-brand app table (fixed slots, no
//!   allocator: a request cannot move the server's memory);
//! * [`launch`] — the pipeline (read sidecar → parse → plan → load
//!   suspended → grants → keeper → watch → lift), every effect behind
//!   a seam so the host tests pin the exact order; the **gate
//!   consult** rides the same pipeline — the digest, the
//!   [`GateOracle`] verdict, and only then the first map;
//! * [`serve`] — the PM_ABI dispatcher (the process words: LAUNCH,
//!   KILL, STATUS, ARGV, RESPAWN, WAIT, SIGNAL — the door the
//!   clients always knew, the `psrv` brand);
//! * [`watch`] — the watch plane (PM v6): tickets, the class servers'
//!   death/exec subscriptions on top of the keeper's own delivery
//!   (DRIVER-MODEL.md §4.1);
//! * [`shim`] — the run loop (the shared ServerLoop: request /
//!   notification branches — the fault and death planes are the
//!   demux-worker round's);
//!
//! ## The split's own words
//!
//! The pid discipline, the birth blob, the exec relay, the zombie
//! reap — all of it is **the loader's** business and none of it is
//! authorization: the pid stays the app's service-channel slot index
//! in THIS server's cap table, the door the apps drain stays the
//! channel this server creates. The one thing the old monolith did
//! that was not loading — the Ed25519 verdict over
//! `SHA-256(image) ‖ SHA-256(manifest)` — is now a consult: the
//! composition arms either the **remote gate** (SRV.Perm's door, the
//! `PM_OP_AUTHORIZE` round-trip over the conveyed frame) or, in the
//! perm-less dev world, the **local gate** (permgate's compiled-in
//! dev key — the same word the monolith ran, loudly logged).
//!
//! ## The ceiling (the design's one rule, unchanged by the split)
//!
//! **An application never receives a capability the launching session
//! did not itself hold and choose to convey.** Every grant is a
//! derivation of a cap that rode the `LAUNCH` call; the manifest only
//! *narrows* (a service it does not declare never reaches the app);
//! and a declared service whose conveyance slot is void refuses the
//! whole launch — the session cannot grant what it does not hold.
//! Because invocation-conveyed capabilities are derivation roots, the
//! session owner's revoke withdraws what the app holds, however it
//! traveled: killing a session's apps is one revoke per conveyed root.
//!
//! ## The signature gate (the consult's shape)
//!
//! The sidecar carries the manifest text and the detached Ed25519
//! signature over `SHA-256(image) || SHA-256(manifest)` — the program
//! *and its permission declaration* (a swapped manifest breaks the
//! signature, so the declaration cannot be widened behind the
//! signer's back). The loader computes the digest of the very bytes
//! it would map, asks the oracle, and maps nothing before the verdict
//! (§3.3 of the link design — no unsigned byte ever reaches a task's
//! address space). `perm.signcheck = off` (SRV.Perm's own fact) is
//! the documented dev mode — the remote gate answers `Unsigned`.
#![no_std]

extern crate alloc;

pub mod cache;
pub mod image;
pub mod launch;
pub mod manifest;
pub mod pipes;
pub mod memfds;
pub mod policy;
pub mod registry;
pub mod serve;
pub mod shim;
pub mod watch;
