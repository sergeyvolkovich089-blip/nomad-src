//! libtrust — the trust core of `srv-keys` (KEYS.md).
//!
//! Everything a verdict needs and nothing a server needs: key
//! identifiers, the fixed-layout certificate (the `Cert` struct of
//! `keys.nidl`), chain verification and the root-signed developer-mode
//! statement. No allocation, no clock of its own (the caller passes
//! `now`), no I/O: the server owns the anchors, the revocations and the
//! time, this crate owns the rules.
//!
//! The rules, in one place:
//!
//! * a certificate says which **purposes** its subject may act for; a
//!   chain keeps only the intersection (an issuer can never grant more
//!   than it holds);
//! * an issuer must hold `CA`; its `path_len` bounds the CA
//!   intermediates below it;
//! * every certificate in the path is inside its validity window
//!   (± the caller's skew) and none is revoked;
//! * an anchor that holds `DEV` counts only while the developer mode is
//!   on (KEYS.md §3);
//! * anything unknown is refused: an algorithm, a version, a critical
//!   constraint, an issuer nobody knows (fail-closed).

#![no_std]

#[cfg(test)]
extern crate std;

pub mod cert;
pub mod chain;
pub mod devmode;
pub mod id;

pub use cert::{verify_ed25519 as verify_message, Cert, CERT_LEN};
pub use chain::{anchor_active, anchor_purposes, verify_any_anchor, verify_anchor_direct, verify_chain, Anchor, Context, NoRevocations, RevokedList, Revocations, Verified, MAX_CHAIN};
pub use devmode::{DevModeStatement, STMT_LEN};
pub use id::{purpose, KeyId, ALG_ED25519};

/// Why a verdict is a no. One word for every module: the server maps it
/// to a `KEYS_E_*` status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustError {
    /// A frame of the wrong length, a bad version, a malformed
    /// constraint list or non-canonical (non-zero reserved) bytes.
    BadFormat,
    /// An algorithm this build does not speak.
    BadAlg,
    /// A signature that does not verify, or a subject id that is not
    /// the fingerprint of its own key.
    BadSignature,
    /// Past `not_after` (or a zero `not_after`).
    Expired,
    /// Before `not_before`.
    NotYetValid,
    /// A certificate or anchor in the path is revoked.
    Revoked,
    /// No anchor at the end of the path (an unknown issuer).
    NoAnchor,
    /// The path does not allow the purpose that was asked.
    PurposeDenied,
    /// An issuer without the `CA` purpose, or a `path_len` exceeded.
    NotCa,
    /// The path is longer than [`MAX_CHAIN`].
    ChainTooDeep,
    /// A constraint marked MUST_UNDERSTAND that this build does not know.
    UnknownCritical,
    /// A developer-mode statement for another device.
    WrongDevice,
    /// A developer-mode statement whose nonce is not above the last.
    Replay,
}
