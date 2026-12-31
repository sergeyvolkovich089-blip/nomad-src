//! The boot helpers: the source walk's filter and the credential
//! read's pure half — everything the entry binary does that is
//! decidable without the kernel, so the host tests can drive it.

use authabi::{AUTH_SERVICE_BRAND, VOID_CAP};
use authcore::{CRED_MAX, SOURCES_MAX};
use nomad::tranche::ROLE_SERVICE;

/// Why the boot refused to freeze the bundle's sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourcesError {
    TooLong,
}

/// The frozen bundle sources: the server's `connect` grants. The
/// walk's filter — a tranche `ROLE_SERVICE` entry (a client-side
/// doorbell sender toward another server; the port's replacement for
/// the old kernel's `abi_id == 4` endpoint scan) whose badge is not
/// the server's own service brand (the escalation decoy — §13's first
/// policy line) — and the list is enumerated **once**, at boot, never
/// re-walked: a mint cannot pollute a list that is not re-read, and
/// `LOGON`'s reported length and `BUNDLE_CAP`'s bounds check are this
/// one fact.
#[derive(Clone, Copy)]
pub struct Sources {
    caps: [u64; SOURCES_MAX],
    len: usize,
}

impl Sources {
    pub const EMPTY: Self = Self { caps: [VOID_CAP; SOURCES_MAX], len: 0 };

    /// Records one source cap (the walk's filter has already run).
    /// Past the budget: the boot refuses — the server never serves a
    /// bundle it cannot name.
    pub fn push(&mut self, cap: u64) -> Result<(), SourcesError> {
        if self.len == SOURCES_MAX {
            return Err(SourcesError::TooLong);
        }
        self.caps[self.len] = cap;
        self.len += 1;
        Ok(())
    }

    /// The walk's filter: a service-sender tranche role (the loader's
    /// connect grants — the badge is the service's brand word), never
    /// the server's own service identity, and never the server's own
    /// store road (the `fsau` FS session holds the `auth` label: a
    /// bundle carrying it would hand every session the user store).
    pub fn accepts(role: u64, brand: u64) -> bool {
        role == ROLE_SERVICE && brand != AUTH_SERVICE_BRAND && brand != fs::FS_AUTH_BRAND
    }

    pub fn as_slice(&self) -> &[u64] {
        &self.caps[..self.len]
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The credential read's pure half: the NUL-trimmed length, bounded
/// by the store's budget + 1. A longer presented secret can never
/// match a stored one (the gate refuses) — the shell reads no
/// further than it can ever need, whatever the frame holds.
pub fn cred_len(window: &[u8]) -> usize {
    let end = window.iter().position(|&b| b == 0).unwrap_or(window.len());
    if end > CRED_MAX + 1 {
        CRED_MAX + 1
    } else {
        end
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_filter_takes_service_senders_but_never_the_own_service() {
        assert!(Sources::accepts(ROLE_SERVICE, u32::from_le_bytes(*b"fsrv") as u64));
        // The tranche's other roles never enter the bundle (the old
        // kernel's `abi_id` scan's vocabulary, reshaped: the doorbell,
        // the pool, the config window are not connect grants).
        assert!(!Sources::accepts(nomad::tranche::ROLE_DOORBELL, u32::from_le_bytes(*b"fsrv") as u64));
        assert!(!Sources::accepts(nomad::tranche::ROLE_POOL, u32::from_le_bytes(*b"fsrv") as u64));
        assert!(!Sources::accepts(nomad::tranche::ROLE_SELF_AS, u32::from_le_bytes(*b"fsrv") as u64));
        // The escalation decoy: the server's own service brand.
        assert!(!Sources::accepts(ROLE_SERVICE, AUTH_SERVICE_BRAND));
        assert!(!Sources::accepts(ROLE_SERVICE, fs::FS_AUTH_BRAND));
    }

    #[test]
    fn the_source_list_refuses_past_its_budget() {
        let mut sources = Sources::EMPTY;
        for i in 0..SOURCES_MAX {
            assert!(sources.push(0x10 + i as u64).is_ok());
        }
        assert_eq!(sources.len(), SOURCES_MAX);
        assert_eq!(sources.push(0x999), Err(SourcesError::TooLong));
        assert_eq!(sources.as_slice().len(), SOURCES_MAX);
    }

    #[test]
    fn the_credential_length_trims_at_the_nul_and_never_overreads() {
        // The secret runs to the NUL.
        let mut page = [0u8; 4096];
        page[..5].copy_from_slice(b"admin");
        assert_eq!(cred_len(&page), 5);
        // An unterminated head: the whole read (the store's compare
        // is the verdict either way).
        let mut unterminated = [7u8; 4096];
        assert_eq!(cred_len(&unterminated), CRED_MAX + 1);
        // The bound holds whatever the frame claims: a longer
        // presented secret can never match a stored one.
        unterminated[CRED_MAX + 2] = 0;
        assert_eq!(cred_len(&unterminated), CRED_MAX + 1);
        // The empty credential (a NUL in the first byte).
        assert_eq!(cred_len(&[0u8; 16]), 0);
    }
}
