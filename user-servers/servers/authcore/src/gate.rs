//! The principal gate — the logon verdict seam. **The store decides
//! nothing about authority**: a principal here is a projection
//! (uid/gid, the libposix `getuid` surface), and the credential check
//! is a *logon gate*, not a capability — the authority a session gets
//! is the capability bundle, minted per brand at `BUNDLE_CAP`. The
//! gate never hands out caps.
//!
//! Names are matched **by bytes**: no UTF-8 requirement, and a
//! garbage name refuses — it never degrades to the default principal.

use authabi::{AUTH_E_BAD_CREDENTIAL, AUTH_E_MUST_CHANGE, AUTH_E_REFUSED};

use crate::{CRED_MAX, NAME_PAD, PRINCIPALS_MAX};

/// The projection a session stores: uid/gid — the `WHOAMI` surface
/// — plus the principal's **rights mask** (the `RIGHTS` surface:
/// the word a session owner reads as its service ceiling; the bits'
/// meanings are the consumers' dictionary, the store's word is
/// opaque data). The session holds the snapshot, never an index into
/// the store: the table is self-contained, nothing dangles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Projection {
    pub uid: u32,
    pub gid: u32,
    /// The principal's rights word (bit meanings: the consumers'
    /// dictionary; the store projects, never interprets).
    pub rights: u32,
}

/// Why a logon refused — the ABI's stable codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateError {
    /// The name names no principal.
    NoSuchPrincipal,
    /// The credential did not verify.
    BadCredential,
    /// A policy refusal (the gate is not accepting logons).
    Refused,
    /// The credential verified; the account must replace it first.
    MustChange,
}

impl GateError {
    /// The ABI's stable code.
    pub const fn code(self) -> u64 {
        match self {
            GateError::NoSuchPrincipal | GateError::Refused => AUTH_E_REFUSED,
            GateError::BadCredential => AUTH_E_BAD_CREDENTIAL,
            GateError::MustChange => AUTH_E_MUST_CHANGE,
        }
    }
}

/// The logon gate. The BETA memory base and the future HLFS
/// protected object are both spellings of it.
pub trait Gate {
    /// The logon verdict. `name: None` (or empty) = the default
    /// principal; `credential: None` = no credential presented.
    fn logon(&self, name: Option<&[u8]>, credential: Option<&[u8]>)
        -> Result<Projection, GateError>;

    /// The auto-bind target (the BETA default principal's projection).
    fn default_projection(&self) -> Result<Projection, GateError>;
}

/// A base record's shape (the constructor's input — borrowed; the
/// store copies into its fixed slots).
pub struct RecSpec<'a> {
    pub name: &'a [u8],
    pub uid: u32,
    pub gid: u32,
    /// The principal's rights word (`WHOAMI`'s sibling surface — see
    /// [`Projection::rights`]).
    pub rights: u32,
    pub credential: Option<&'a [u8]>,
}

/// The constructor's shape refusals: a record past the store's fixed
/// budget (a boot failure, never a silent truncation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreShape {
    NameTooLong,
    CredentialTooLong,
    TooManyPrincipals,
    BadDefault,
}

/// The fixed principal base: up to [`PRINCIPALS_MAX`] records held
/// inline (name ≤ 15 bytes, credential ≤ [`CRED_MAX`] bytes) — the
/// BETA single-admin base, allocation-free. The plaintext compare is
/// acceptable here exactly because the BETA base holds no secrets
/// (§13); the protected-object form lands with the HLFS round.
pub struct FixedStore {
    entries: [Option<Rec>; PRINCIPALS_MAX],
    default_at: usize,
}

#[derive(Clone, Copy)]
struct Rec {
    name: [u8; NAME_PAD],
    name_len: usize,
    uid: u32,
    gid: u32,
    rights: u32,
    credential: Option<Cred>,
}

#[derive(Clone, Copy)]
struct Cred {
    bytes: [u8; CRED_MAX],
    len: usize,
}

impl Cred {
    /// The presented credential's verdict against the stored one.
    fn matches(&self, presented: Option<&[u8]>) -> bool {
        match presented {
            Some(p) => self.len == p.len() && &self.bytes[..self.len] == p,
            None => false,
        }
    }
}

/// The logon gate's core rule: the stored credential and the
/// presented one must agree in kind — a credential-less record logs
/// in without one (the BETA auto shape) and refuses a presented
/// credential (the shape lies about the store).
fn verify(rec: &Rec, credential: Option<&[u8]>) -> Result<(), GateError> {
    match (&rec.credential, credential) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(GateError::BadCredential),
        (Some(stored), Some(_)) => {
            if stored.matches(credential) {
                Ok(())
            } else {
                Err(GateError::BadCredential)
            }
        }
        (Some(_), None) => Err(GateError::BadCredential),
    }
}

impl FixedStore {
    /// Seeds the store. `default_at` names the auto-logon target (the
    /// caller's contract); a shape past the fixed budgets refuses —
    /// the boot fails, nothing truncates.
    pub fn new(entries: &[RecSpec], default_at: usize) -> Result<Self, StoreShape> {
        if entries.len() > PRINCIPALS_MAX {
            return Err(StoreShape::TooManyPrincipals);
        }
        if default_at >= entries.len() {
            return Err(StoreShape::BadDefault);
        }
        let mut slots: [Option<Rec>; PRINCIPALS_MAX] = [None; PRINCIPALS_MAX];
        for (at, spec) in entries.iter().enumerate() {
            if spec.name.len() > NAME_PAD - 1 {
                return Err(StoreShape::NameTooLong);
            }
            let credential = match spec.credential {
                None => None,
                Some(bytes) => {
                    if bytes.len() > CRED_MAX {
                        return Err(StoreShape::CredentialTooLong);
                    }
                    let mut cred = Cred { bytes: [0; CRED_MAX], len: bytes.len() };
                    cred.bytes[..bytes.len()].copy_from_slice(bytes);
                    Some(cred)
                }
            };
            let mut name = [0u8; NAME_PAD];
            name[..spec.name.len()].copy_from_slice(spec.name);
            slots[at] = Some(Rec {
                name,
                name_len: spec.name.len(),
                uid: spec.uid,
                gid: spec.gid,
                rights: spec.rights,
                credential,
            });
        }
        Ok(Self { entries: slots, default_at })
    }

    /// The single-admin BETA base: one credential-less admin record
    /// (the facts' `auth.admin` / uid / gid / rights — the entry's
    /// contract).
    pub fn single_admin(
        name: &[u8],
        uid: u32,
        gid: u32,
        rights: u32,
        credential: Option<&[u8]>,
    ) -> Result<Self, StoreShape> {
        Self::new(&[RecSpec { name, uid, gid, rights, credential }], 0)
    }
}

impl Gate for FixedStore {
    fn logon(
        &self,
        name: Option<&[u8]>,
        credential: Option<&[u8]>,
    ) -> Result<Projection, GateError> {
        let at = match name {
            // The empty name = the default principal (the inline
            // convention — the FS path shape).
            None | Some(b"") => self.default_at,
            Some(bytes) => self
                .entries
                .iter()
                .position(
                    |e| matches!(e, Some(rec) if rec.name_len == bytes.len()
                        && &rec.name[..rec.name_len] == bytes),
                )
                .ok_or(GateError::NoSuchPrincipal)?,
        };
        // The None arm is the constructor invariant's backstop (both
        // paths derive from live records) — fail-closed, no panic.
        match &self.entries[at] {
            Some(rec) => {
                verify(rec, credential)?;
                Ok(Projection { uid: rec.uid, gid: rec.gid, rights: rec.rights })
            }
            None => Err(GateError::Refused),
        }
    }

    fn default_projection(&self) -> Result<Projection, GateError> {
        match &self.entries[self.default_at] {
            Some(rec) => Ok(Projection { uid: rec.uid, gid: rec.gid, rights: rec.rights }),
            None => Err(GateError::Refused),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_single_admin_base_projects_itself() {
        let store = FixedStore::single_admin(b"admin", 0, 0, authabi::AUTH_RIGHTS_ALL as u32, None)
            .unwrap();
        let p = store.default_projection().unwrap();
        assert_eq!(p, Projection { uid: 0, gid: 0, rights: authabi::AUTH_RIGHTS_ALL as u32 });
        // The empty name is the default principal (both spellings).
        assert_eq!(store.logon(None, None), Ok(p));
        assert_eq!(store.logon(Some(b""), None), Ok(p));
        // A presented credential to a credential-less record: the
        // shape lies — refuse.
        assert_eq!(store.logon(Some(b"admin"), Some(b"x")), Err(GateError::BadCredential));
    }

    #[test]
    fn a_credentialed_record_verifies_by_bytes() {
        let store = FixedStore::new(
            &[
                RecSpec {
                    name: b"root",
                    uid: 0,
                    gid: 0,
                    rights: authabi::AUTH_RIGHTS_ALL as u32,
                    credential: Some(&[1, 2, 3]),
                },
                RecSpec {
                    name: b"guest",
                    uid: 1000,
                    gid: 1000,
                    rights: 0,
                    credential: None,
                },
            ],
            0,
        )
        .unwrap();
        assert_eq!(
            store.logon(Some(b"root"), Some(&[1, 2, 3][..])),
            Ok(Projection { uid: 0, gid: 0, rights: authabi::AUTH_RIGHTS_ALL as u32 })
        );
        assert_eq!(store.logon(Some(b"root"), Some(&[1, 2, 4][..])), Err(GateError::BadCredential));
        assert_eq!(store.logon(Some(b"root"), None), Err(GateError::BadCredential));
        // The guest logs in without a credential; the name decides
        // (and the guest's rights word rides its own projection).
        assert_eq!(
            store.logon(Some(b"guest"), None),
            Ok(Projection { uid: 1000, gid: 1000, rights: 0 })
        );
        assert_eq!(store.logon(Some(b"guest"), Some(b"x")), Err(GateError::BadCredential));
        // An unknown name: the stable refusal. A garbage (non-UTF8)
        // name refuses too — it never degrades to the default.
        assert_eq!(store.logon(Some(b"nobody"), None), Err(GateError::NoSuchPrincipal));
        assert_eq!(store.logon(Some(&[0xFF, 0xFE]), None), Err(GateError::NoSuchPrincipal));
    }

    #[test]
    fn the_shapes_refuse_past_the_budgets() {
        let long_name = [7u8; 16];
        assert!(matches!(
            FixedStore::single_admin(&long_name, 0, 0, 0, None),
            Err(StoreShape::NameTooLong)
        ));
        let long_cred = [9u8; CRED_MAX + 1];
        assert!(matches!(
            FixedStore::single_admin(b"admin", 0, 0, 0, Some(&long_cred)),
            Err(StoreShape::CredentialTooLong)
        ));
        assert!(
            matches!(FixedStore::new(&[], 0), Err(StoreShape::BadDefault)),
            "no default principal, no auto-bind target"
        );
    }
}
