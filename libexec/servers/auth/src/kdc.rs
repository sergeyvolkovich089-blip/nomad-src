//! The Kerberos client half — srv-auth's fourth gate's KDC walk
//! (AUTH-REMOTE-DESIGN.md §3, BRIEF-5 §3 "phase 2′"). One `logon`
//! drives the whole exchange inside the FSM's single flight:
//! AS-REQ (PA-ENC-TIMESTAMP, usage 1) → AS-REP (EncASRepPart, usage
//! 3) → TGS-REQ (sname `host/mimoza`, the AP-REQ credential with the
//! authenticator usage 7 and the body checksum usage 6) → TGS-REP
//! (EncTGSRepPart, usage 8) → the service ticket, whose enc-part the
//! gate opens with the host key (usage 2) — the cname and the local
//! identity inside are the verdict.
//!
//! The salt is the RFC 4120 §4 word: `realm‖principal`, no separator
//! (AUTHR stays at the bare principal — its own protocol, untouched).
//! The password becomes the base key at the door and dies with the
//! call: the wire only ever sees ciphertexts and MACs.
//!
//! The seam is one datagram round-trip plus a clock
//! ([`KdcTransport`] — the same pair shape [`crate::authr::
//! AuthrTransport`] rides): the real half is [`crate::netpool::
//! NsTransport`] aimed at the KDC's port 88; the host tests drive
//! the reference server ([`crate::kdcref::KdcrefServer`]) over an
//! in-memory pair. The SSO wing ([`crate::sso`]) lives in the same
//! gate: a credential that parses as a whole AP-REQ is the ticket
//! word — everything else is a password.

extern crate alloc;

use alloc::vec::Vec;
use krbabi::{
    ApReq, Authenticator, Checksum, EncTicketPart, KdcRep, KdcRepPart, KdcReq, KdcReqBody,
    KrbError, KrbTime, PaData, PaEncTs, PrincipalName, Realm, DGRAM_MAX, ENCTYPE, MSG_AS_REP,
    MSG_TGS_REP, PA_ENC_TIMESTAMP, PA_TGS_REQ, STRING_MAX,
};
use authcore::{Gate, GateError, Projection};

use crate::authr::{AuthrTransport, Identity};
use crate::crypto::{checksum, decrypt, derive_usage, encrypt, string2key, KEY_LEN};
use crate::netpool::{FramePlane, NsCall, NsTransport};
use crate::sso::SsoValidator;
use crate::vars::REALM_MAX;

/// The clock skew every Kerberos window carries — the honest ±5 min
/// limit (a named constant, not magic; the design doc's §6.2 word).
pub const SKEW_MS: u64 = 300_000;
/// The clock skew in whole seconds (the GeneralizedTime compare's own
/// granularity).
pub const SKEW_SECS: u64 = SKEW_MS / 1000;
/// The KDC's port (the lane this module's transport aims at — the
/// AUTHR lane rides the same class on 8899).
pub const KDC_PORT: u64 = 88;
/// The host principal this server is — the TGS walk's `sname` and
/// every ticket's own name (srv-auth *is* host/mimoza).
pub const HOST_SERVICE: &[u8] = b"host/mimoza";
/// A ticket's validity (ms) — the reference KDC's own policy word.
pub const TICKET_LIFE_MS: u64 = 8 * 3_600_000;

/// The transport seam: one datagram out, one answer in, a clock —
/// the same shape the AUTHR client rides (the pair-real/fake
/// discipline of the house).
pub trait KdcTransport {
    /// Sends `out`, waits for the answer, writes it into `in_buf`;
    /// `Err` — the KDC is unreachable (the degrade word).
    fn roundtrip(&mut self, out: &[u8], in_buf: &mut [u8]) -> Result<usize, u64>;
    /// The clock (ms since boot — the preauth's and the windows'
    /// own word).
    fn now_ms(&self) -> u64;
}

/// The real KDC lane: the NSOCK transport aimed at port 88 (the
/// `AuthrTransport` impl is the same roundtrip — one method table
/// for both lanes).
impl<S: NsCall, P: FramePlane> KdcTransport for NsTransport<S, P> {
    fn roundtrip(&mut self, out: &[u8], in_buf: &mut [u8]) -> Result<usize, u64> {
        AuthrTransport::roundtrip(self, out, in_buf)
    }

    fn now_ms(&self) -> u64 {
        AuthrTransport::now_ms(self)
    }
}

/// Why the KDC walk refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdcErr {
    /// The transport never answered (the lane's own word — the
    /// caller's degrade trigger).
    Unreachable,
    /// The reply's shape or crypto refused (a lying datagram).
    Protocol,
    /// The KDC answered a KRB-ERROR with this code.
    Kdc(u64),
}

/// One whole walk's answer: the service ticket (its enc-part is the
/// host key's own word), the service session key (the SSO client's
/// future credential material) and the client principal.
pub struct KdcOutcome {
    /// The `host/mimoza` service ticket — the gate opens it with the
    /// host key (usage 2).
    pub ticket: krbabi::Ticket,
    /// The service session key (EncTGSRepPart's key — the ticket
    /// carries the same word inside its enc-part).
    pub service_key: [u8; KEY_LEN],
    /// The client principal the KDC named (the AS walk's own word,
    /// echoed by both reps).
    pub cname: PrincipalName,
}

/// The Kerberos client: one logon at a time (the FSM serializes its
/// callers — the same discipline the AUTHR client rides).
pub struct KdcClient<T: KdcTransport> {
    transport: T,
    /// The walk's correlation word (the nonce the reps must echo).
    tag: u64,
}

impl<T: KdcTransport> KdcClient<T> {
    /// A client over a transport; `tag` — the nonce word (the walk's
    /// own correlation: AS echoes it, TGS echoes `tag+1`).
    pub fn new(transport: T, tag: u64) -> Self {
        Self { transport, tag }
    }

    /// The transport (the composition's own — the health probe's).
    pub fn transport(&mut self) -> &mut T {
        &mut self.transport
    }

    /// One whole logon: the AS walk, then the TGS walk for this
    /// host's service ticket. The password dies with the call — only
    /// the derived key ever exists.
    pub fn logon(
        &mut self,
        principal: &[u8],
        password: &[u8],
        realm: &[u8],
    ) -> Result<KdcOutcome, KdcErr> {
        if principal.is_empty() || principal.len() > STRING_MAX
            || realm.is_empty() || realm.len() > REALM_MAX
        {
            return Err(KdcErr::Protocol);
        }
        // The RFC 4120 §4 salt: realm‖principal, no separator — the
        // string2key word the reference KDC agrees on by the same
        // rule (AUTHR's bare-principal salt is its own protocol).
        let mut salt = Vec::with_capacity(realm.len() + principal.len());
        salt.extend_from_slice(realm);
        salt.extend_from_slice(principal);
        let key = string2key(password, &salt);
        let cname = PrincipalName::new(principal).ok_or(KdcErr::Protocol)?;
        let realm_r = Realm::new(realm).ok_or(KdcErr::Protocol)?;

        // ---- 1. AS-REQ: the preauth timestamp under the client's key.
        // A fresh nonce per walk (RFC 4120 §5.4.1: the reply must echo
        // the request's nonce — a reused one admits a replayed AS-REP).
        self.tag = crate::crypto::fresh_u64(self.tag.wrapping_add(2));
        let now = self.transport.now_ms();
        let pa = PaEncTs { timestamp: KrbTime::from_ms(now), usec: 0 };
        let mut pt = [0u8; 32];
        let n = pa.encode(&mut pt).ok_or(KdcErr::Protocol)?;
        let cipher = encrypt(&derive_usage(&key, 1), &confounder(&key, now), &pt[..n]);
        let padata = PaData::new(PA_ENC_TIMESTAMP, &cipher).ok_or(KdcErr::Protocol)?;
        let body = KdcReqBody {
            cname: Some(cname),
            realm: realm_r,
            sname: None,
            till: None,
            nonce: self.tag,
            etype: ENCTYPE,
        };
        let req = KdcReq::as_req(body, Some(padata));
        let reply = self.send(&req)?;

        // ---- 2. AS-REP: the TGT and the TGS session key (usage 3).
        let rep = KdcRep::decode(&reply).ok_or(KdcErr::Protocol)?;
        if rep.msg_type != MSG_AS_REP {
            return Err(KdcErr::Protocol);
        }
        let pt3 = decrypt(&derive_usage(&key, 3), rep.enc_part.cipher_bytes())
            .ok_or(KdcErr::Protocol)?;
        let part = KdcRepPart::decode(&pt3).ok_or(KdcErr::Protocol)?;
        // The nonce echo and the wrapper's own word (EncASRepPart is
        // [25]) — a lying echo is a lying datagram.
        if part.msg_type != 25 || part.nonce != self.tag {
            return Err(KdcErr::Protocol);
        }
        let tgs_key = part.key.key;
        let tgt = rep.ticket;

        // ---- 3. TGS-REQ: this host's service ticket, the AP-REQ
        // credential (authenticator usage 7, cksum usage 6 — the TGS
        // session key's own words, RFC 8009).
        let now2 = self.transport.now_ms();
        let sname = PrincipalName::new(HOST_SERVICE).ok_or(KdcErr::Protocol)?;
        let body2 = KdcReqBody {
            cname: None,
            realm: realm_r,
            sname: Some(sname),
            till: None,
            nonce: self.tag.wrapping_add(1),
            etype: ENCTYPE,
        };
        let mut body_der = [0u8; 512];
        let bn = body2.encode_bytes(&mut body_der).ok_or(KdcErr::Protocol)?;
        let kc6 = derive_usage(&tgs_key, 6);
        let ck = checksum(&kc6.kc, &body_der[..bn]);
        let cksum = Checksum::new_hmac(&ck).ok_or(KdcErr::Protocol)?;
        let auth = Authenticator {
            crealm: realm_r,
            cname,
            cksum: Some(cksum),
            cusec: (now2 % 1000) * 1000,
            ctime: KrbTime::from_ms(now2),
        };
        let mut auth_der = [0u8; 256];
        let an = auth.encode(&mut auth_der).ok_or(KdcErr::Protocol)?;
        let cipher7 = encrypt(&derive_usage(&tgs_key, 7), &confounder(&tgs_key, now2), &auth_der[..an]);
        let auth_enc = krbabi::EncryptedData::new(&cipher7).ok_or(KdcErr::Protocol)?;
        let ap = ApReq { ticket: tgt, authenticator: auth_enc };
        let mut ap_der = [0u8; DGRAM_MAX];
        let apn = ap.encode(&mut ap_der).ok_or(KdcErr::Protocol)?;
        let padata2 = PaData::new(PA_TGS_REQ, &ap_der[..apn]).ok_or(KdcErr::Protocol)?;
        let req2 = KdcReq::tgs_req(body2, Some(padata2));
        let reply2 = self.send(&req2)?;

        // ---- 4. TGS-REP: the service key (usage 8) and the ticket.
        let rep2 = KdcRep::decode(&reply2).ok_or(KdcErr::Protocol)?;
        if rep2.msg_type != MSG_TGS_REP {
            return Err(KdcErr::Protocol);
        }
        let pt8 = decrypt(&derive_usage(&tgs_key, 8), rep2.enc_part.cipher_bytes())
            .ok_or(KdcErr::Protocol)?;
        let part2 = KdcRepPart::decode(&pt8).ok_or(KdcErr::Protocol)?;
        if part2.msg_type != 26 || part2.nonce != self.tag.wrapping_add(1) {
            return Err(KdcErr::Protocol);
        }
        Ok(KdcOutcome {
            ticket: rep2.ticket,
            service_key: part2.key.key,
            cname: rep2.cname,
        })
    }

    /// One roundtrip: encode, send, take the reply bytes (the KDC's
    /// honest refusal — the KRB-ERROR — maps to the walk's own word).
    fn send(&mut self, req: &KdcReq) -> Result<Vec<u8>, KdcErr> {
        let mut out = [0u8; DGRAM_MAX];
        let n = req.encode(&mut out).ok_or(KdcErr::Protocol)?;
        let mut in_buf = [0u8; DGRAM_MAX];
        let rn = self
            .transport
            .roundtrip(&out[..n], &mut in_buf)
            .map_err(|_| KdcErr::Unreachable)?;
        // The honest server answers the rep — or the KRB-ERROR, the
        // whole vocabulary of its refusals.
        if let Some(err) = KrbError::decode(&in_buf[..rn]) {
            return Err(KdcErr::Kdc(err.error_code));
        }
        Ok(in_buf[..rn].to_vec())
    }
}

/// The encryption confounder — the 16 bytes the enctype's own body
/// carries before the plaintext: the key's own HMAC over the clock,
/// with the kernel CSPRNG XOR-ed over it on the target
/// ([`crate::crypto::fresh`]) — sampled whenever the generator is
/// seeded, never weaker than the derivation.
fn confounder(key: &[u8; KEY_LEN], now: u64) -> [u8; 16] {
    let mut msg = [0u8; 14 + 8];
    msg[..14].copy_from_slice(b"krb-confounder");
    msg[14..].copy_from_slice(&now.to_be_bytes());
    let full = crate::crypto::hmac_sha384(key, &msg);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    crate::crypto::fresh(&mut out);
    out
}

/// The KDC gate — the Kerberos composition's own [`Gate`]: the
/// password walk (AS→TGS→the ticket's identity) and the SSO wing (a
/// credential that parses as an AP-REQ) live inside one `logon`, the
/// FSM none the wiser (the modes-within-one-logon word, §4).
pub struct KdcGate<T: KdcTransport> {
    client: core::cell::RefCell<KdcClient<T>>,
    /// The realm (the composition's own fact — the salt and the
    /// tickets' realm word).
    realm: [u8; REALM_MAX],
    realm_len: usize,
    /// The host principal's long-term key (the fact's hex decode).
    hostkey: [u8; KEY_LEN],
    /// The SSO validator (the replay book rides the gate).
    sso: core::cell::RefCell<SsoValidator>,
}

impl<T: KdcTransport> KdcGate<T> {
    /// A gate over a transport, aimed at a realm, holding the host
    /// key (the wiring's own three facts).
    pub fn new(transport: T, tag: u64, realm: &[u8], hostkey: &[u8; KEY_LEN]) -> Self {
        let mut realm_buf = [0u8; REALM_MAX];
        realm_buf[..realm.len()].copy_from_slice(realm);
        Self {
            client: core::cell::RefCell::new(KdcClient::new(transport, tag)),
            realm: realm_buf,
            realm_len: realm.len(),
            hostkey: *hostkey,
            sso: core::cell::RefCell::new(SsoValidator::new()),
        }
    }

    /// The realm's bytes (the composition's own fact).
    fn realm_bytes(&self) -> &[u8] {
        &self.realm[..self.realm_len]
    }


    /// Opens the service ticket with the host key (usage 2): the
    /// cname and the local identity inside are the verdict's own
    /// words. A ticket that does not name this host — or a realm the
    /// composition never wired — refuses, never guesses.
    fn ticket_identity(&self, ticket: &krbabi::Ticket) -> Result<Identity, GateError> {
        if ticket.sname.as_bytes() != HOST_SERVICE || ticket.realm.as_bytes() != self.realm_bytes() {
            return Err(GateError::BadCredential);
        }
        let pt = decrypt(&derive_usage(&self.hostkey, 2), ticket.enc_part.cipher_bytes())
            .ok_or(GateError::BadCredential)?;
        let part = EncTicketPart::decode(&pt).ok_or(GateError::BadCredential)?;
        // The ticket's identity must be the KDC's own word (the
        // authorization-data this subset rides).
        let Some(ad) = part.authorization_data else {
            return Err(GateError::BadCredential);
        };
        Ok(Identity { uid: ad.uid, gid: ad.gid, rights: ad.rights })
    }
}

impl<T: KdcTransport> Gate for KdcGate<T> {
    fn logon(
        &self,
        name: Option<&[u8]>,
        credential: Option<&[u8]>,
    ) -> Result<Projection, GateError> {
        let (Some(name), Some(credential)) = (name, credential) else {
            return Err(GateError::Refused);
        };
        // The SSO wing first: a credential that parses as a whole
        // AP-REQ (0x6E + pvno 5 + msg-type 14) is the ticket word —
        // the name rides advisory (the ticket's cname is the
        // cryptographic claim); anything else is the password.
        if let Some(ap) = ApReq::decode(credential) {
            let now = self.client.borrow_mut().transport().now_ms();
            return match self.sso.borrow_mut().validate(&ap, self.realm_bytes(), &self.hostkey, now) {
                Ok(id) => Ok(id.into()),
                Err(_) => Err(GateError::BadCredential),
            };
        }
        // The password walk: the whole AS→TGS exchange inside this
        // one call, then the ticket's identity under the host key.
        let outcome = self
            .client
            .borrow_mut()
            .logon(name, credential, self.realm_bytes());
        match outcome {
            Ok(o) => self.ticket_identity(&o.ticket).map(Into::into),
            // The unreachable word is the degrade's own trigger —
            // a working KDC's refusal stays itself (the brief's map).
            Err(KdcErr::Unreachable) => Err(GateError::Refused),
            Err(KdcErr::Kdc(code)) if code == krbabi::KDC_ERR_PREAUTH_FAILED => {
                Err(GateError::BadCredential)
            }
            Err(KdcErr::Kdc(code)) if code == krbabi::KDC_ERR_C_PRINCIPAL_UNKNOWN => {
                Err(GateError::NoSuchPrincipal)
            }
            // Everything else — a lying datagram, an unknown error
            // code — is the honest refusal (fail-closed under
            // `kerberos`, the degrade word under `kerberos+local`).
            _ => Err(GateError::Refused),
        }
    }

    fn default_projection(&self) -> Result<Projection, GateError> {
        // KDC worlds never default — a logon or nothing.
        Err(GateError::Refused)
    }
}

// ---------------------------------------------------------------------------
// Host tests: the Kerberos smoke over the in-memory pair (the phase-3
// host round — the full login, the refusals, the SSO wing, the
// unreachable word's two compositions)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::kdcref::KdcrefServer;
    use std::vec::Vec;

    /// The in-memory transport pair: the reference KDC answers the
    /// walk's own datagrams (the smoke's wire — the same discipline
    /// the AUTHR pair rides).
    struct Pair<'a> {
        server: &'a mut KdcrefServer,
        now: u64,
        unreachable: bool,
    }

    impl KdcTransport for Pair<'_> {
        fn roundtrip(&mut self, out: &[u8], in_buf: &mut [u8]) -> Result<usize, u64> {
            if self.unreachable {
                return Err(0xE0);
            }
            let reply = self.server.handle(out, self.now);
            in_buf[..reply.len()].copy_from_slice(&reply);
            Ok(reply.len())
        }

        fn now_ms(&self) -> u64 {
            self.now
        }
    }

    const NOW: u64 = 1_000_000; // any epoch word — the windows' own clock
    const HOSTKEY: [u8; KEY_LEN] = [0x42u8; KEY_LEN];
    const SEED: [u8; 32] = [7u8; 32];
    const REALM: &[u8] = b"MIMOZA";

    fn server() -> KdcrefServer {
        let mut kdc = KdcrefServer::new(SEED, REALM, &HOSTKEY);
        kdc.add(b"sergey", b"s3cret", 1000, 100, 0x1FF).expect("add");
        kdc.add(b"olga", b"panda-2", 2000, 100, 0x1F).expect("add");
        kdc
    }

    fn pair(server: &mut KdcrefServer) -> Pair<'_> {
        Pair { server, now: NOW, unreachable: false }
    }

    /// The SSO client's own AP-REQ: the walk's service ticket plus an
    /// authenticator under the service session key (usage 11) — the
    /// credential the LOGON frame carries (the remote user's
    /// representative).
    fn ap_req_of(outcome: &KdcOutcome, now: u64) -> Vec<u8> {
        let auth = Authenticator {
            crealm: Realm::new(REALM).expect("realm"),
            cname: outcome.cname,
            cksum: None,
            cusec: (now % 1000) * 1000,
            ctime: KrbTime::from_ms(now),
        };
        let mut auth_der = [0u8; 256];
        let an = auth.encode(&mut auth_der).expect("fits");
        let cipher =
            encrypt(&derive_usage(&outcome.service_key, 11), &confounder(&outcome.service_key, now), &auth_der[..an]);
        let ap = ApReq {
            ticket: outcome.ticket,
            authenticator: krbabi::EncryptedData::new(&cipher).expect("fits"),
        };
        let mut out = [0u8; DGRAM_MAX];
        let n = ap.encode(&mut out).expect("fits");
        out[..n].to_vec()
    }

    #[test]
    fn the_full_walk_answers_the_identity() {
        let mut kdc = server();
        let mut client = KdcClient::new(pair(&mut kdc), 7);
        let outcome = client.logon(b"sergey", b"s3cret", REALM).expect("the walk");
        // The service ticket names this host; the walk's cname is the
        // principal; the service key rode the TGS-REP's part.
        assert_eq!(outcome.cname.as_bytes(), b"sergey");
        assert_eq!(outcome.ticket.sname.as_bytes(), HOST_SERVICE);
        assert_eq!(outcome.ticket.realm.as_bytes(), REALM);
        // The gate opens the ticket under the host key: the identity
        // inside is the KDC's own word for the user.
        let gate = KdcGate::new(pair(&mut kdc), 1, REALM, &HOSTKEY);
        let id = gate.ticket_identity(&outcome.ticket).expect("the ticket's identity");
        assert_eq!(id, Identity { uid: 1000, gid: 100, rights: 0x1FF });
    }

    #[test]
    fn a_wrong_password_is_the_bad_credential_word() {
        let mut kdc = server();
        let gate = KdcGate::new(pair(&mut kdc), 1, REALM, &HOSTKEY);
        // The KDC answers PREAUTH_FAILED (24) — the gate's own map.
        assert_eq!(
            gate.logon(Some(b"sergey"), Some(b"wrong")).unwrap_err(),
            GateError::BadCredential
        );
    }

    #[test]
    fn a_stranger_is_no_such_principal() {
        let mut kdc = server();
        let gate = KdcGate::new(pair(&mut kdc), 1, REALM, &HOSTKEY);
        // The KDC answers C_PRINCIPAL_UNKNOWN (6) — the gate's own map.
        assert_eq!(
            gate.logon(Some(b"nobody"), Some(b"x")).unwrap_err(),
            GateError::NoSuchPrincipal
        );
    }

    #[test]
    fn an_unreachable_kdc_is_the_refused_word() {
        let mut kdc = server();
        let gate = KdcGate::new(
            Pair { server: &mut kdc, now: NOW, unreachable: true },
            1,
            REALM,
            &HOSTKEY,
        );
        // The transport never answers: the gate's honest Refused — the
        // degrade trigger under `kerberos+local`, the answer under
        // fail-closed `kerberos`.
        assert_eq!(
            gate.logon(Some(b"sergey"), Some(b"s3cret")).unwrap_err(),
            GateError::Refused
        );
        // No half-words: the KDC worlds never default.
        assert_eq!(gate.default_projection().unwrap_err(), GateError::Refused);
    }

    #[test]
    fn the_sso_wing_logs_on_by_the_ticket_alone() {
        let mut kdc = server();
        // The remote representative's walk (its own lane): the
        // service ticket + the service session key.
        let outcome = {
            let mut client = KdcClient::new(pair(&mut kdc), 7);
            client.logon(b"sergey", b"s3cret", REALM).expect("the walk")
        };
        // The AP-REQ rides the credential frame; the password never
        // appears (the ticket is the credential).
        let ap = ap_req_of(&outcome, NOW);
        let gate = KdcGate::new(pair(&mut kdc), 1, REALM, &HOSTKEY);
        let p = gate.logon(Some(b"sergey"), Some(&ap)).expect("the SSO logon");
        assert_eq!(
            p,
            Projection { uid: 1000, gid: 100, rights: 0x1FF }
        );
        // A garbage credential is a password, not an AP-REQ — the
        // password path answers for it (a refused proof, here).
        assert_eq!(
            gate.logon(Some(b"sergey"), Some(b"not-an-ap-req")).unwrap_err(),
            GateError::BadCredential
        );
    }

    #[test]
    fn a_replayed_ap_req_refuses() {
        let mut kdc = server();
        let outcome = {
            let mut client = KdcClient::new(pair(&mut kdc), 7);
            client.logon(b"sergey", b"s3cret", REALM).expect("the walk")
        };
        let ap = ap_req_of(&outcome, NOW);
        let gate = KdcGate::new(pair(&mut kdc), 1, REALM, &HOSTKEY);
        // The first presentation answers the identity.
        assert!(gate.logon(Some(b"sergey"), Some(&ap)).is_ok());
        // The second is the replay word — the book's own refusal.
        assert_eq!(
            gate.logon(Some(b"sergey"), Some(&ap)).unwrap_err(),
            GateError::BadCredential
        );
    }

    #[test]
    fn the_second_user_walks_her_own_identity() {
        let mut kdc = server();
        let gate = KdcGate::new(pair(&mut kdc), 1, REALM, &HOSTKEY);
        let p = gate.logon(Some(b"olga"), Some(b"panda-2")).expect("olga's walk");
        assert_eq!(p, Projection { uid: 2000, gid: 100, rights: 0x1F });
    }

    #[test]
    fn the_skew_window_is_the_named_five_minutes() {
        // The design doc's §6.2 word: ±5 min, a constant, not magic.
        assert_eq!(SKEW_MS, 300_000);
        assert_eq!(SKEW_SECS, 300);
        // The KDC lane is the reference server's own port.
        assert_eq!(KDC_PORT, 88);
    }
}
