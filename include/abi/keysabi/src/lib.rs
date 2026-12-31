//! KEYS_ABI — the SRV.Keys protocol (KEYS.md): the keyring server's
//! public plane (anchors, verification, the revocation epoch, the
//! developer-mode switch) and the declared words of its private plane,
//! licenses and sync.
//!
//! The words are generated from `include/proto/keys.nidl`: every frame's layout
//! lives in the schema (`VerifyFrame`, `DevModeProof`, `Anchor`, the
//! 512-byte `Cert` that `libtrust` decodes).

#![no_std]

mod proto;

pub use proto::*;
