//! libpam — the OpenPAM-shaped authentication library (the pam_auth
//! round): the `pam_*` verb row over SRV.Auth's AUTH_ABI plane.
//!
//! ## What this library is (and whose numbers it speaks)
//!
//! The constants are **OpenPAM's own** (the XSSO numbering,
//! `contrib/openpam`'s `pam_constants.h`, verbatim — the return codes
//! `PAM_SUCCESS..PAM_BAD_CONSTANT` 0..33, the item types
//! `PAM_SERVICE..PAM_HOST` 1..13, the message styles, the flags):
//! a Linux-PAM-linked module that hears our numbers hears OpenPAM's.
//! The verb row is OpenPAM's shape — `pam_start` / `pam_end` /
//! `pam_authenticate` / `pam_acct_mgmt` / `pam_setcred` /
//! `pam_open_session` / `pam_close_session` / `pam_set_item` /
//! `pam_get_item` / `pam_get_user` / `pam_strerror` — with the
//! honest refusals spelled per verb (`pam_chauthtok` answers
//! `PAM_SERVICE_ERR`: the store's change-tok round is the
//! protected-store round's word, never pretended).
//!
//! ## The one module: pam_auth (the compiled-in policy)
//!
//! OpenPAM stacks modules per service out of `pam.d`; this world has
//! no file plane in the library yet, so the compiled-in policy is
//! OpenPAM's **`other` row** — every service runs the one module,
//! `pam_auth`, and the module's verbs ride SRV.Auth's own words:
//!
//! | PAM verb | the AUTH plane's word |
//! |---|---|
//! | `pam_authenticate` | `AUTH_OP_LOGON` — the user + the conversation's `PAM_PROMPT_ECHO_OFF` authtok (a preset `PAM_AUTHTOK` item rides instead of the prompt), the secret in a conveyed frame |
//! | `pam_acct_mgmt` | `AUTH_OP_WHOAMI` — the bound session's principal projection |
//! | `pam_setcred` | `AUTH_OP_RIGHTS` — the principal's rights mask |
//! | `pam_open_session` | the LOGON's already-bound session (the AUTH plane's LOGON **is** the session's birth — the honest divergence, spelled in `module`) |
//! | `pam_close_session` | `AUTH_OP_LOGOFF` — the bundle's minted caps die with it |
//!
//! The module never mints a capability of its own: the plane rides a
//! **conveyed auth-service cap** (the caller arms the library with
//! its own — the capability discipline, the same stance every client
//! plane in this tree keeps).
//!
//! ## The seams
//!
//! * [`client::AuthPlane`] — the AUTH_ABI seam: [`client::RealAuth`]
//!   (a ClientSession to the conveyed `asrv` door — the target
//!   composition's plane) and [`client::FakeAuth`] (the scripted
//!   host world);
//! * [`api::Pam`] — the handle and the verb row (the items, the
//!   conversation, the session word);
//! * [`module`] — pam_auth itself (the status row onto the PAM row);
//! * [`codes`] — the constants, pinned by their own tests.
//!
//! ## The divergences (each one deliberate, each one documented)
//!
//! * the conversation's responses are **the callback's own storage,
//!   borrowed for the call's duration** (OpenPAM's malloc'd response
//!   is the heap world's shape; the module copies and never frees —
//!   the no_std contract, spelled in `module`);
//! * `PAM_AUTHTOK` may be preset through the item row (the client's
//!   own shortcut, OpenPAM's module-privacy row traded for the v1's
//!   one-module world — the stack privacy round would take it back);
//! * the user name rides the LOGON inline word: ≤ 15 bytes (AUTH_ABI's
//!   `NAME_MAX` — the machine's own budget, not OpenPAM's `LOGIN_NAME_MAX`);
//! * `pam_get_item(PAM_CONV)` answers `PAM_BAD_ITEM`: the conv is a
//!   Rust struct riding the handle, not bytes the item row can carry;
//! * `PAM_SILENT` is accepted-inert (the log plane is the kernel
//!   ring's — no verbosity to silence), the `*_CRED` flags likewise
//!   (the rights word is the answer, the flags' distinctions are the
//!   cred-cache round's word).

#![no_std]

pub mod codes;
pub mod client;
pub mod module;
pub mod api;
