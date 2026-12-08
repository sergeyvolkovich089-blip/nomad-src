//! The SSO wing of the KDC gate — the AP-REQ validator
//! (AUTH-REMOTE-DESIGN.md §3's SSO word, BRIEF-5 §3 "phase 2′"): a
//! credential that parses as a whole AP-REQ (a service ticket for
//! this host plus an authenticator) logs on without a password —
//! the ticket *is* the credential.
//!
//! The walk, per the subset's own usage table:
//!
//! 1. the ticket must name this host (`host/mimoza@REALM`);
//! 2. the ticket's enc-part opens under the **host key, usage 2** —
//!    the service session key inside is the next word's key;
//! 3. the authenticator opens under the **service session key,
//!    usage 11**;
//! 4. the replay book: the authenticator's `(cname, ctime, cusec)`
//!    is single-use (a second presentation refuses);
//! 5. the ticket's authorization-data is the local identity — the
//!    same ad-data word the password walk's ticket carries.
//!
//! In v1 the AP-REQ rides the LOGON credential frame (the remote
//! user's representative); the network listener over netsockabi is
//! the later round's own composition (the design doc's §6.4 word).

use krbabi::{ApReq, Authenticator, EncTicketPart, KrbTime, PrincipalName};

use crate::authr::Identity;
use crate::crypto::{decrypt, derive_usage, KEY_LEN};
use crate::kdc::{HOST_SERVICE, SKEW_SECS};

/// The replay book's bound (bounded, fixed — the no_std discipline;
/// the oldest mark is the book's own recycle).
pub const REPLAY_MAX: usize = 8;

/// One seen authenticator: the claim's own triple.
struct Mark {
    cname: PrincipalName,
    ctime: KrbTime,
    cusec: u64,
}

/// The SSO validator: the replay book over the seen authenticators,
/// one `validate` per presented AP-REQ.
pub struct SsoValidator {
    seen: [Option<Mark>; REPLAY_MAX],
    /// The book's write cursor (the oldest-recycle discipline: the
    /// cursor wraps, the full book forgets its oldest word).
    cursor: usize,
}

/// Why the AP-REQ refused — one honest vocabulary (the gate maps
/// every refusal to `BadCredential`: a refused ticket is a refused
/// credential, never a degrade).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsoRefused {
    /// The ticket does not name this host/realm, or a shape refused
    /// (the DER, the crypto, the names).
    Shape,
    /// The ticket's endtime is past (the skew's own window).
    Expired,
    /// The authenticator was already presented (the replay word).
    Replay,
}

impl SsoValidator {
    /// The empty book.
    pub const fn new() -> Self {
        Self { seen: [const { None }; REPLAY_MAX], cursor: 0 }
    }

    /// Validates one AP-REQ against the host key: the ticket's
    /// service session key, the authenticator's freshness and its
    /// single use, and the local identity the ticket carries.
    pub fn validate(
        &mut self,
        ap: &ApReq,
        realm: &[u8],
        hostkey: &[u8; KEY_LEN],
        now_ms: u64,
    ) -> Result<Identity, SsoRefused> {
        // 1. The ticket must name this host in this realm (a ticket
        //    for another service is not this gate's word).
        if ap.ticket.sname.as_bytes() != HOST_SERVICE || ap.ticket.realm.as_bytes() != realm {
            return Err(SsoRefused::Shape);
        }
        // 2. The ticket opens under the host key, usage 2 — the
        //    service session key inside keys the authenticator.
        let pt = decrypt(&derive_usage(hostkey, 2), ap.ticket.enc_part.cipher_bytes())
            .ok_or(SsoRefused::Shape)?;
        let part = EncTicketPart::decode(&pt).ok_or(SsoRefused::Shape)?;
        let now_secs = now_ms / 1000;
        if now_secs > part.endtime.unix_secs().saturating_add(SKEW_SECS) {
            return Err(SsoRefused::Expired);
        }
        let svc_key = part.key.key;
        // 3. The authenticator opens under the service session key,
        //    usage 11.
        let apt = decrypt(&derive_usage(&svc_key, 11), ap.authenticator.cipher_bytes())
            .ok_or(SsoRefused::Shape)?;
        let auth = Authenticator::decode(&apt).ok_or(SsoRefused::Shape)?;
        //    The claim's names must agree with the ticket's (the
        //    authenticator's cname is the claimant, the ticket's is
        //    the KDC's own word for the same principal).
        if auth.cname.as_bytes() != part.cname.as_bytes() || auth.crealm.as_bytes() != realm {
            return Err(SsoRefused::Shape);
        }
        // 4. The replay book: the triple is single-use.
        if self.seen.iter().flatten().any(|m| {
            m.cname.as_bytes() == auth.cname.as_bytes()
                && m.ctime.text == auth.ctime.text
                && m.cusec == auth.cusec
        }) {
            return Err(SsoRefused::Replay);
        }
        self.seen[self.cursor] = Some(Mark {
            cname: auth.cname,
            ctime: auth.ctime,
            cusec: auth.cusec,
        });
        self.cursor = (self.cursor + 1) % REPLAY_MAX;
        // 5. The ticket's own identity — the same ad-data the
        //    password walk's ticket carries (one word, both paths).
        let Some(ad) = part.authorization_data else {
            return Err(SsoRefused::Shape);
        };
        Ok(Identity { uid: ad.uid, gid: ad.gid, rights: ad.rights })
    }
}
