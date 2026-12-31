//! The reference KDC half — the smoke's own Kerberos authority
//! (AUTH-REMOTE-DESIGN.md §3, BRIEF-5 §3 "phase 2′"): the
//! principal table (`add` — the password becomes the RFC-salted
//! base key and dies), the host key of `host/mimoza@REALM`, and the
//! two exchanges the walk speaks — the AS round (PA-ENC-TS check
//! under usage 1, the TGT + EncASRepPart under usage 3) and the TGS
//! round (the authenticator's checksum under usage 6 and its
//! encryption under usage 7, the service ticket + ad-data under the
//! host key usage 2, EncTGSRepPart under usage 8).
//!
//! A host module (the smoke drives it over an in-memory transport
//! pair); its own task on the wire is the boot-bundle round's
//! composition (`servers/kdcref`, port 88).
//!
//! The KRB-ERROR vocabulary this subset answers is exactly two
//! words — `KDC_ERR_C_PRINCIPAL_UNKNOWN` (6) and
//! `KDC_ERR_PREAUTH_FAILED` (24): an unknown principal, a refused
//! proof, an expired window, a lying checksum, a replayed
//! authenticator — the closed set the client maps (24 →
//! BadCredential, 6 → NoSuchPrincipal, прочее → Refused).

extern crate alloc;

use alloc::vec::Vec;
use krbabi::{
    ApReq, Authenticator, Checksum, EncTicketPart, EncryptionKey, KdcRep, KdcRepPart, KdcReq,
    KrbError, KrbTime, PaEncTs, PrincipalName, Realm, DGRAM_MAX, KDC_ERR_C_PRINCIPAL_UNKNOWN,
    KDC_ERR_PREAUTH_FAILED, MSG_AS_REP, MSG_AS_REQ, MSG_TGS_REP, MSG_TGS_REQ, PA_ENC_TIMESTAMP, PA_TGS_REQ,
    PVNO, STRING_MAX,
};

use crate::crypto::{checksum, decrypt, derive_usage, encrypt, string2key, hmac_sha384, KEY_LEN};
use crate::kdc::{HOST_SERVICE, SKEW_SECS, TICKET_LIFE_MS};
use crate::vars::REALM_MAX;

/// The principal table's bound (the reference server's own budget —
/// the smoke's guests carry a handful).
pub const USERS_MAX: usize = 16;
/// The TGS authenticator replay book's bound (the AS preauth window
/// is the clock's own — a replayed timestamp inside the window is
/// the same proof, and the walk's nonce discipline covers the rest).
const REPLAY_MAX: usize = 8;

/// One user record: the principal, the identity, the RFC-salted base
/// key (never the password).
struct Rec {
    name: [u8; STRING_MAX],
    len: usize,
    uid: u32,
    gid: u32,
    rights: u32,
    key: [u8; KEY_LEN],
}

/// One seen TGS authenticator (the replay book's own triple).
struct Mark {
    cname: PrincipalName,
    ctime: KrbTime,
    cusec: u64,
}

/// The reference KDC.
pub struct KdcrefServer {
    users: Vec<Rec>,
    realm: [u8; REALM_MAX],
    realm_len: usize,
    /// The host principal's key — the word both tickets ride under
    /// (usage 2): srv-auth is `host/mimoza`, and it holds the same
    /// word on its side (the fact's hex decode).
    hostkey: [u8; KEY_LEN],
    /// The key mill's seed (the composition's own secret; the
    /// smoke's is the bootcfg word).
    seed: [u8; 32],
    /// The mill's monotone word.
    mill: u64,
    /// The TGS authenticators' replay book.
    replay: [Option<Mark>; REPLAY_MAX],
    replay_at: usize,
}

impl KdcrefServer {
    /// A KDC over a seed, a realm and the host key (the wiring's own
    /// three words — the same facts the client side reads).
    pub fn new(seed: [u8; 32], realm: &[u8], hostkey: &[u8; KEY_LEN]) -> Self {
        let mut realm_buf = [0u8; REALM_MAX];
        realm_buf[..realm.len()].copy_from_slice(realm);
        Self {
            users: Vec::new(),
            realm: realm_buf,
            realm_len: realm.len(),
            hostkey: *hostkey,
            seed,
            mill: 0,
            replay: [const { None }; REPLAY_MAX],
            replay_at: 0,
        }
    }

    /// Adds a user (the password becomes the RFC 4120 §4-salted base
    /// key here and dies: `salt = realm‖name`, no separator — the
    /// same word the client walk derives).
    pub fn add(
        &mut self,
        name: &[u8],
        password: &[u8],
        uid: u32,
        gid: u32,
        rights: u32,
    ) -> Result<(), ()> {
        if name.is_empty() || name.len() > STRING_MAX || self.users.len() >= USERS_MAX {
            return Err(());
        }
        let mut rec_name = [0u8; STRING_MAX];
        rec_name[..name.len()].copy_from_slice(name);
        let mut salt = Vec::with_capacity(self.realm_len + name.len());
        salt.extend_from_slice(&self.realm[..self.realm_len]);
        salt.extend_from_slice(name);
        self.users.push(Rec {
            name: rec_name,
            len: name.len(),
            uid,
            gid,
            rights,
            key: string2key(password, &salt),
        });
        Ok(())
    }

    /// The realm's bytes (the tickets' own word).
    fn realm_bytes(&self) -> &[u8] {
        &self.realm[..self.realm_len]
    }

    fn find_user(&self, name: &[u8]) -> Option<&Rec> {
        self.users.iter().find(|r| &r.name[..r.len] == name)
    }

    /// The key mill: the seed's own HMAC word, monotone, with the
    /// kernel CSPRNG over it on the target ([`crate::crypto::fresh`]).
    fn next_key(&mut self, label: &[u8]) -> [u8; KEY_LEN] {
        self.mill = self.mill.wrapping_add(1);
        let mut msg = Vec::with_capacity(label.len() + 8);
        msg.extend_from_slice(label);
        msg.extend_from_slice(&self.mill.to_be_bytes());
        let tag = hmac_sha384(&self.seed, &msg);
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&tag[..KEY_LEN]);
        // Session keys are sampled on the target (the kernel CSPRNG
        // over the mill): the smoke's constant seed no longer makes
        // them predictable.
        crate::crypto::fresh(&mut key);
        key
    }

    /// One session-ticket body: the service session key inside, the
    /// principal's identity riding the authorization-data, the
    /// enc-part under the host key (usage 2 — the subset's word).
    fn ticket_for(
        &mut self,
        sname: &[u8],
        cname: PrincipalName,
        key: &[u8; KEY_LEN],
        identity: krbabi::LocalIdentity,
        now_ms: u64,
    ) -> krbabi::Ticket {
        let endtime = KrbTime::from_ms(now_ms + TICKET_LIFE_MS);
        let part = EncTicketPart {
            key: EncryptionKey::new(key).expect("32 bytes"),
            crealm: Realm::new(self.realm_bytes()).expect("the wired realm"),
            cname,
            authtime: KrbTime::from_ms(now_ms),
            endtime,
            authorization_data: Some(identity),
        };
        let mut pt = [0u8; 512];
        let n = part.encode(&mut pt).expect("fits the ticket budget");
        let cipher = encrypt(&derive_usage(&self.hostkey, 2), &confounder(&self.hostkey, now_ms), &pt[..n]);
        krbabi::Ticket {
            tkt_vno: PVNO,
            realm: Realm::new(self.realm_bytes()).expect("the wired realm"),
            sname: PrincipalName::new(sname).expect("the service word"),
            enc_part: krbabi::EncryptedData::new(&cipher).expect("fits the cipher budget"),
        }
    }

    /// The encryption confounder (the client's own discipline — the
    /// key's HMAC over the clock, derived, never sampled).
    #[allow(dead_code)]
    fn confounder_fn(&self, now_ms: u64) -> [u8; 16] {
        confounder(&self.hostkey, now_ms)
    }

    /// Serves one datagram; `now_ms` — the KDC's clock (the fake's
    /// word in the smoke, TIME_NOW's on the target). The answer is
    /// the reply's whole datagram.
    pub fn handle(&mut self, bytes: &[u8], now_ms: u64) -> Vec<u8> {
        let Some(req) = KdcReq::decode(bytes) else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        // The decoder already pins msg-type ∈ {AS-REQ, TGS-REQ}; the
        // catch-all arm stays so a future wire word is refused here,
        // never silently served as TGS.
        match req.msg_type {
            MSG_AS_REQ => self.as_req(req, now_ms),
            MSG_TGS_REQ => self.tgs_req(req, now_ms),
            _ => self.error(now_ms, KDC_ERR_PREAUTH_FAILED),
        }
    }

    /// The AS round: the preauth check (usage 1, the ±5 min window),
    /// the TGT and the EncASRepPart (usage 3).
    fn as_req(&mut self, req: KdcReq, now_ms: u64) -> Vec<u8> {
        // The preauth must ride the one shape this subset speaks.
        let Some(pa) = req.padata.filter(|p| p.pa_type == PA_ENC_TIMESTAMP) else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        let Some(cname) = req.body.cname else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        let Some(rec) = self.find_user(cname.as_bytes()) else {
            return self.error(now_ms, KDC_ERR_C_PRINCIPAL_UNKNOWN);
        };
        // The record's words copy out before the mutable mill runs
        // (the borrow's own discipline).
        let rec_key = rec.key;
        let (uid, gid, rights) = (rec.uid, rec.gid, rec.rights);
        // PA-ENC-TIMESTAMP under the client's key, usage 1 — the
        // window is the honest ±5 min (the named skew, not magic).
        let pt = match decrypt(&derive_usage(&rec_key, 1), pa.value_bytes()) {
            Some(pt) => pt,
            None => return self.error(now_ms, KDC_ERR_PREAUTH_FAILED),
        };
        let Some(ts) = PaEncTs::decode(&pt) else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        let now_secs = now_ms / 1000;
        let drift = ts.timestamp.unix_secs().abs_diff(now_secs);
        if drift > SKEW_SECS {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        }
        // The TGT: the TGS session key, the identity riding the
        // authorization-data, the enc-part under the host key (2).
        let tgs_key = self.next_key(b"kdc-tgs");
        let identity = krbabi::LocalIdentity { uid, gid, rights };
        let tgt_sname = {
            // The TGT's own service word — `krbtgt/REALM` in the
            // one-component spelling this subset pins.
            let mut name = Vec::with_capacity(7 + self.realm_len);
            name.extend_from_slice(b"krbtgt/");
            name.extend_from_slice(self.realm_bytes());
            name
        };
        let tgt = self.ticket_for(&tgt_sname, cname, &tgs_key, identity, now_ms);
        // EncASRepPart [25] under the client's key, usage 3.
        let part = KdcRepPart {
            msg_type: 25,
            key: EncryptionKey::new(&tgs_key).expect("32 bytes"),
            nonce: req.body.nonce,
            authtime: KrbTime::from_ms(now_ms),
            endtime: KrbTime::from_ms(now_ms + TICKET_LIFE_MS),
            srealm: Realm::new(self.realm_bytes()).expect("the wired realm"),
            sname: PrincipalName::new(&tgt_sname).expect("the service word"),
        };
        let mut part_der = [0u8; 256];
        let n = part.encode(&mut part_der).expect("fits the part budget");
        let cipher = encrypt(&derive_usage(&rec_key, 3), &confounder(&rec_key, now_ms), &part_der[..n]);
        let rep = KdcRep {
            msg_type: MSG_AS_REP,
            crealm: Realm::new(self.realm_bytes()).expect("the wired realm"),
            cname,
            ticket: tgt,
            enc_part: krbabi::EncryptedData::new(&cipher).expect("fits the cipher budget"),
        };
        let mut out = [0u8; DGRAM_MAX];
        let n = rep.encode(&mut out).expect("fits the datagram budget");
        out[..n].to_vec()
    }

    /// The TGS round: the TGT opens under the host key (usage 2),
    /// the authenticator under the TGS session key (usage 7) with
    /// its checksum (usage 6); the service ticket + the
    /// EncTGSRepPart (usage 8) are the answer.
    fn tgs_req(&mut self, req: KdcReq, now_ms: u64) -> Vec<u8> {
        let Some(pa) = req.padata.filter(|p| p.pa_type == PA_TGS_REQ) else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        let Some(ap) = ApReq::decode(pa.value_bytes()) else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        // The TGT: the enc-part under the host key, usage 2.
        let Some(pt) = decrypt(&derive_usage(&self.hostkey, 2), ap.ticket.enc_part.cipher_bytes())
        else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        let Some(tpart) = EncTicketPart::decode(&pt) else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        // The ticket's life (the skew's own grace on the expiry).
        let now_secs = now_ms / 1000;
        if now_secs > tpart.endtime.unix_secs().saturating_add(SKEW_SECS) {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        }
        let tgs_key = tpart.key.key;
        // The authenticator under the TGS session key, usage 7.
        let Some(apt) = decrypt(&derive_usage(&tgs_key, 7), ap.authenticator.cipher_bytes()) else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        let Some(auth) = Authenticator::decode(&apt) else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        // The checksum over the req-body under the TGS session key,
        // usage 6 — the same bytes the client summed (the universal
        // tags keep the standalone encoding identical).
        let Some(ck) = auth.cksum else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        let mut body_der = [0u8; 512];
        let Some(bn) = req.body.encode_bytes(&mut body_der) else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        let expect = checksum(&derive_usage(&tgs_key, 6).kc, &body_der[..bn]);
        if ck.checksum != expect || ck.cksumtype != Checksum::CKSUMTYPE {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        }
        // The replay book: the authenticator's triple is single-use.
        if self.replay.iter().flatten().any(|m| {
            m.cname.as_bytes() == auth.cname.as_bytes()
                && m.ctime.text == auth.ctime.text
                && m.cusec == auth.cusec
        }) {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        }
        self.replay[self.replay_at] = Some(Mark {
            cname: auth.cname,
            ctime: auth.ctime,
            cusec: auth.cusec,
        });
        self.replay_at = (self.replay_at + 1) % REPLAY_MAX;
        // The service: this host and no other (the KDC serves
        // exactly the composition's own service word).
        let Some(sname) = req.body.sname else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        if sname.as_bytes() != HOST_SERVICE {
            return self.error(now_ms, KDC_ERR_C_PRINCIPAL_UNKNOWN);
        }
        // The service ticket: the same identity the TGT carried, the
        // enc-part under the host key (usage 2).
        let Some(identity) = tpart.authorization_data else {
            return self.error(now_ms, KDC_ERR_PREAUTH_FAILED);
        };
        let svc_key = self.next_key(b"kdc-svc");
        let ticket = self.ticket_for(HOST_SERVICE, tpart.cname, &svc_key, identity, now_ms);
        // EncTGSRepPart [26] under the TGS session key, usage 8.
        let part = KdcRepPart {
            msg_type: 26,
            key: EncryptionKey::new(&svc_key).expect("32 bytes"),
            nonce: req.body.nonce,
            authtime: KrbTime::from_ms(now_ms),
            endtime: KrbTime::from_ms(now_ms + TICKET_LIFE_MS),
            srealm: Realm::new(self.realm_bytes()).expect("the wired realm"),
            sname: PrincipalName::new(HOST_SERVICE).expect("the service word"),
        };
        let mut part_der = [0u8; 256];
        let n = part.encode(&mut part_der).expect("fits the part budget");
        let cipher = encrypt(&derive_usage(&tgs_key, 8), &confounder(&tgs_key, now_ms), &part_der[..n]);
        let rep = KdcRep {
            msg_type: MSG_TGS_REP,
            crealm: Realm::new(self.realm_bytes()).expect("the wired realm"),
            cname: tpart.cname,
            ticket,
            enc_part: krbabi::EncryptedData::new(&cipher).expect("fits the cipher budget"),
        };
        let mut out = [0u8; DGRAM_MAX];
        let n = rep.encode(&mut out).expect("fits the datagram budget");
        out[..n].to_vec()
    }

    /// One KRB-ERROR answer (the closed vocabulary's own two words).
    fn error(&self, now_ms: u64, code: u64) -> Vec<u8> {
        let err = KrbError {
            // The subset pins ctime present (the universal tags'
            // own demand): the server's clock is the honest word it
            // holds when the client's is unknown.
            ctime: KrbTime::from_ms(now_ms),
            stime: KrbTime::from_ms(now_ms),
            susec: (now_ms % 1000) * 1000,
            error_code: code,
        };
        let mut out = [0u8; DGRAM_MAX];
        let n = err.encode(&mut out).expect("the error fits the budget");
        out[..n].to_vec()
    }
}

/// The encryption confounder (the discipline both halves share — the
/// key's own HMAC over the clock, derived, never sampled).
fn confounder(key: &[u8; KEY_LEN], now: u64) -> [u8; 16] {
    let mut msg = [0u8; 14 + 8];
    msg[..14].copy_from_slice(b"krb-confounder");
    msg[14..].copy_from_slice(&now.to_be_bytes());
    let full = hmac_sha384(key, &msg);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    crate::crypto::fresh(&mut out);
    out
}
