//! SRV.Perm — the **authorization server** (docs/servers.md §14, the
//! iter-14 loader split's other half): the signature gate. Everything
//! the old monolith did that was *loading* — the manifest parse, the
//! suspended load, the endowment mints, the registry, the
//! argv/respawn/wait/signal words — moved to **SRV.Exec** (the
//! loader that speaks PM_ABI's process words behind the same "psrv"
//! door the clients always knew); what stayed here is the one thing
//! that was never loading: the detached-signature verdict over
//! `SHA-256(image) ‖ SHA-256(manifest)` and the key custody behind it.
//!
//! * [`serve`] — the `PM_OP_AUTHORIZE` dispatcher: the conveyed
//!   permgate frame through a one-page read-only window, the local
//!   gate's verdict, the reply's verdict word. Fail-closed is the
//!   server's own law — an unreadable frame is a refusal, never an
//!   unsigned pass;
//! * [`shim`] — the run loop (the shared ServerLoop over the doorbell —
//!   a request-only world now: the gate has no children, no death
//!   watches, nothing to reap);
//! * [`vars`] — the `perm.*` facts reader (the key and the
//!   `perm.signcheck` mode — host-side; the target composition runs
//!   the documented defaults).
//!
//! ## The consult's shape (the loader's side of the contract)
//!
//! The loader computes the image digest of the very bytes it would
//! map, the manifest digest out of the sidecar text it parsed, and the
//! 64-byte signature tail; it writes the three into one frame
//! (permgate's 128-byte record) and conveys the frame's reference
//! with the `PM_OP_AUTHORIZE` request. The reply's verdict word is
//! `PM_AUTH_VERIFIED` / `PM_AUTH_UNSIGNED` / `PM_AUTH_REFUSED` —
//! pergate's `Admit` on the wire. The verdict is asked **before the
//! first map** (§3.3 of the link design — no unsigned byte ever
//! reaches a task's address space); the gate's own `perm.signcheck`
//! mode lives here, with the key.
//!
//! ## The ceiling (unchanged by the split — now the loader's
//! construction to keep, the gate's signature to cover)
//!
//! **An application never receives a capability the launching session
//! did not itself hold and choose to convey** — the manifest only
//! *narrows*, and a swapped manifest cannot widen the grants: the
//! signature covers the program *and its permission declaration*
//! (a swapped manifest breaks the signature). The signature gate's
//! compiled-in dev key is permgate's `DEV_PUBKEY` (a published test
//! identity; production keys arrive by the facts).
#![no_std]

pub mod serve;
pub mod shim;

/// The `perm.*` facts reader (host and target).
pub mod vars;
