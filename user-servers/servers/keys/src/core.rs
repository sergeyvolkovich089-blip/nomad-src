//! The keys state machine. One request in, one answer out.
//!
//! The state is an immutable [`Snapshot`] behind an `Arc`: a mutation
//! (an anchor added or revoked, the developer mode switched) builds the
//! next snapshot, bumps the epoch and swaps it in; a verification works
//! on the snapshot it started with. The verdict cache is keyed by the
//! epoch, so a bump retires every cached verdict at once.
//!
//! Time is the caller's (`Clock`): wall-clock nanoseconds since 1601, or
//! nothing before the RTC is read. Without a clock a certificate path
//! fails closed (`E_NO_CLOCK`); an anchor-direct signature still
//! verifies (anchors that never expire need no clock, anchors that
//! expire are refused).

use alloc::sync::Arc;
use alloc::vec::Vec;

use keysabi::*;
use libtrust::{
    anchor_active, anchor_purposes, purpose, verify_any_anchor, verify_anchor_direct, verify_chain, verify_message,
    Anchor, Cert,
    Context, DevModeStatement, KeyId, RevokedList, TrustError, Verified, ALG_ED25519, CERT_LEN,
};
use sha2::{Digest, Sha256};

/// The clock skew tolerated at the ends of a validity window (HLFS
/// tokens: ±30 s).
pub const SKEW_NS: u64 = 30_000_000_000;
/// The most anchors the table holds.
pub const MAX_ANCHORS: usize = 64;
/// The verdict cache's size (a ring: the oldest goes first).
pub const CACHE_SIZE: usize = 64;
/// Certificates one frame carries.
const MAX_CERTS: usize = 7;
const FRAME_LEN: usize = 4096;

/// The client frames this server reads and writes (the kernel's map,
/// copy and unmap behind it; the host tests script it).
pub trait Frames {
    /// Copies the first `out.len()` bytes of the frame the client sent.
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<(), ()>;
    /// Writes `data` to the front of the client's frame.
    fn write_frame(&mut self, cap: u64, data: &[u8]) -> Result<(), ()>;
    /// Drops a cap this server holds and will not keep.
    fn drop_cap(&mut self, cap: u64);
}

/// The wall clock: nanoseconds since 1601, or `None` before it is known.
pub trait Clock {
    fn now(&self) -> Option<u64>;
}

/// The reply words: `[tag, status, r0, r1]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub data: [u64; 4],
}

impl Answer {
    fn ok(tag: u64, r0: u64, r1: u64) -> Answer {
        Answer { data: [tag, KEYS_OK, r0, r1] }
    }
    fn status(tag: u64, status: u64) -> Answer {
        Answer { data: [tag, status, 0, 0] }
    }
}

/// The libtrust refusal as a protocol status.
pub fn status_of(e: TrustError) -> u64 {
    match e {
        TrustError::BadFormat => KEYS_E_BAD_FRAME,
        TrustError::BadAlg => KEYS_E_BAD_ALG,
        TrustError::BadSignature => KEYS_E_BAD_SIG,
        TrustError::Expired => KEYS_E_EXPIRED,
        TrustError::NotYetValid => KEYS_E_NOT_YET,
        TrustError::Revoked => KEYS_E_REVOKED,
        TrustError::NoAnchor => KEYS_E_NO_KEY,
        TrustError::PurposeDenied => KEYS_E_DENIED,
        TrustError::NotCa | TrustError::ChainTooDeep | TrustError::UnknownCritical => KEYS_E_BAD_CERT,
        TrustError::WrongDevice => KEYS_E_WRONG_DEVICE,
        TrustError::Replay => KEYS_E_REPLAY,
    }
}

/// Everything a verdict depends on, immutable once published.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub anchors: Vec<Anchor>,
    pub revoked: Vec<KeyId>,
    /// Starts at 1; every change of the above bumps it.
    pub epoch: u64,
    pub devmode: bool,
    /// The highest developer-mode nonce accepted (replay guard).
    pub last_nonce: u64,
    /// This device's platform fingerprint (what statements are bound to).
    pub device: KeyId,
}

impl Snapshot {
    pub fn new(anchors: Vec<Anchor>, device: KeyId) -> Snapshot {
        Snapshot { anchors, revoked: Vec::new(), epoch: 1, devmode: false, last_nonce: 0, device }
    }

    fn context<'a>(&self, now: u64, revoked: &'a RevokedList<'a>) -> Context<'a> {
        Context { now, skew: SKEW_NS, dev_mode: self.devmode, revoked }
    }
}

/// A cached chain verdict.
#[derive(Clone, Copy)]
struct CacheEntry {
    epoch: u64,
    key: [u8; 32],
    verdict: Verified,
}

#[derive(Default)]
struct VerifyCache {
    entries: Vec<CacheEntry>,
    hits: u64,
}

impl VerifyCache {
    fn get(&mut self, epoch: u64, key: &[u8; 32], now: u64) -> Option<Verified> {
        let e = self.entries.iter().find(|e| e.epoch == epoch && e.key == *key)?;
        // A verdict outlives its earliest not_after by no more than the skew.
        if e.verdict.valid_until != 0 && now > e.verdict.valid_until.saturating_add(SKEW_NS) {
            return None;
        }
        let v = e.verdict;
        self.hits += 1;
        Some(v)
    }

    fn put(&mut self, epoch: u64, key: [u8; 32], verdict: Verified) {
        if self.entries.len() >= CACHE_SIZE {
            self.entries.remove(0);
        }
        self.entries.push(CacheEntry { epoch, key, verdict });
    }
}

/// The server.
pub struct Keys<F: Frames, C: Clock> {
    pub frames: F,
    pub clock: C,
    /// `perm.signcheck`: `false` is the documented development world,
    /// where the loader's gate consult answers UNSIGNED (no check at
    /// all). Only the gate dialect reads it; VERIFY always checks.
    pub signcheck: bool,
    snap: Arc<Snapshot>,
    cache: VerifyCache,
    /// Words for the watchers: `EVENT << 32 | detail`. The serve layer
    /// drains them with [`Keys::take_events`].
    events: Vec<u64>,
}

impl<F: Frames, C: Clock> Keys<F, C> {
    pub fn new(frames: F, clock: C, snapshot: Snapshot) -> Self {
        Keys { frames, clock, signcheck: true, snap: Arc::new(snapshot), cache: VerifyCache::default(), events: Vec::new() }
    }

    /// The published snapshot (cheap: an `Arc` clone).
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snap.clone()
    }

    /// Chain verdicts served from the cache so far (tests, diagnostics).
    pub fn cache_hits(&self) -> u64 {
        self.cache.hits
    }

    /// The event words queued since the last call.
    pub fn take_events(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.events)
    }

    /// Publishes the next snapshot: bumps the epoch, retires the cache.
    fn publish(&mut self, mut next: Snapshot, event: u64) {
        next.epoch += 1;
        self.snap = Arc::new(next);
        self.cache.entries.clear();
        self.events.push(event);
    }

    pub fn serve(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Answer {
        let [op, tag, a, b] = data;
        let answer = if badge == permabi::PM_GATE_BRAND {
            // The loader's door speaks the gate dialect and nothing else.
            self.gate(tag, op, caps[0])
        } else {
            self.dispatch(badge, op, tag, a, b, caps)
        };
        // Whatever the request carried is read already (or never needed).
        for cap in caps {
            if cap != VOID_CAP {
                self.frames.drop_cap(cap);
            }
        }
        answer
    }

    fn dispatch(&mut self, badge: u64, op: u64, tag: u64, a: u64, b: u64, caps: [u64; 4]) -> Answer {
        match op {
            KEYS_OP_ANCHORS_GET => self.anchors_get(tag, a, caps[0]),
            KEYS_OP_TRUST_QUERY => self.trust_query(tag, a, b),
            KEYS_OP_VERIFY => self.verify(tag, a, b, caps[0]),
            KEYS_OP_EPOCH => Answer::ok(tag, self.snap.epoch, self.snap.devmode as u64),
            KEYS_OP_DEVMODE_SET => self.devmode_set(badge, tag, a, b, caps[0]),
            KEYS_OP_ANCHOR_ADD => self.anchor_add(tag, caps[0]),
            KEYS_OP_ANCHOR_REVOKE => self.anchor_revoke(badge, tag, a),
            op if ops::known(op) => Answer::status(tag, KEYS_E_UNSUPPORTED),
            _ => Answer::status(tag, KEYS_E_BAD_OPCODE),
        }
    }

    /// The loader's consult (permabi's AUTHORIZE): the conveyed record
    /// is `SHA-256(image) ‖ SHA-256(manifest) ‖ signature`, which is
    /// the head of a VerifyFrame; the signer is not named, so every
    /// active anchor holding APP_SIGN is tried. The verdict words are
    /// the loader's own: VERIFIED, UNSIGNED (the development world,
    /// `signcheck` off) or REFUSED. Any refusal here is fail-closed.
    fn gate(&mut self, tag: u64, op: u64, frame: u64) -> Answer {
        let reply = |status: u64, word: u64| Answer { data: [tag, status, word, 0] };
        if op != permabi::PM_OP_AUTHORIZE {
            return reply(permabi::PM_E_BAD_OPCODE, 0);
        }
        if frame == VOID_CAP {
            return reply(permabi::PM_E_BAD_FRAME, 0);
        }
        let mut rec = [0u8; permgate::GATE_FRAME_LEN];
        if self.frames.read_frame(frame, &mut rec).is_err() {
            return reply(permabi::PM_E_BAD_HANDLE, 0);
        }
        if !self.signcheck {
            return reply(permabi::PM_OK, permabi::PM_AUTH_UNSIGNED);
        }
        let snap = self.snap.clone();
        let list = RevokedList(&snap.revoked);
        let ctx = snap.context(self.clock.now().unwrap_or(u64::MAX), &list);
        let sig: [u8; 64] = rec[64..128].try_into().unwrap();
        match verify_any_anchor(&ctx, &snap.anchors, purpose::APP_SIGN, &rec[..64], &sig) {
            Ok(_) => reply(permabi::PM_OK, permabi::PM_AUTH_VERIFIED),
            Err(_) => reply(permabi::PM_OK, permabi::PM_AUTH_REFUSED),
        }
    }

    /// Reads the client's frame once.
    fn read(&mut self, cap: u64, out: &mut [u8]) -> Result<(), u64> {
        if cap == VOID_CAP {
            return Err(KEYS_E_BAD_FRAME);
        }
        self.frames.read_frame(cap, out).map_err(|_| KEYS_E_BAD_FRAME)
    }

    // -- the public plane ------------------------------------------------

    fn anchors_get(&mut self, tag: u64, cursor: u64, out: u64) -> Answer {
        if out == VOID_CAP {
            return Answer::status(tag, KEYS_E_BAD_FRAME);
        }
        let snap = self.snap.clone();
        let from = (cursor as usize).min(snap.anchors.len());
        let upto = (from + KEYS_MAX_ANCHORS_PER_CALL).min(snap.anchors.len());
        let mut buf = alloc::vec![0u8; (upto - from) * 128];
        for (i, a) in snap.anchors[from..upto].iter().enumerate() {
            let mut flags = 0;
            if snap.revoked.contains(&a.id) {
                flags |= KEYS_ANCHOR_REVOKED as u32;
            }
            if a.purpose & purpose::DEV != 0 && !snap.devmode {
                flags |= KEYS_ANCHOR_DORMANT as u32;
            }
            let row = keysabi::Anchor {
                key_id: a.id.0,
                alg: a.alg as u32,
                purpose: a.purpose,
                not_after: a.not_after,
                flags,
                path_len: a.path_len as u32,
                pubkey: a.pubkey,
            };
            row.encode_into(&mut buf[i * 128..]);
        }
        if !buf.is_empty() && self.frames.write_frame(out, &buf).is_err() {
            return Answer::status(tag, KEYS_E_BAD_FRAME);
        }
        Answer::ok(tag, (upto - from) as u64, snap.epoch)
    }

    fn trust_query(&mut self, tag: u64, short: u64, want: u64) -> Answer {
        let snap = self.snap.clone();
        let list = RevokedList(&snap.revoked);
        // No clock: an anchor that expires is out; one that never does stays.
        let ctx = snap.context(self.clock.now().unwrap_or(u64::MAX), &list);
        match anchor_purposes(&ctx, &snap.anchors, short) {
            None => Answer::status(tag, KEYS_E_NO_KEY),
            Some(p) if want & !(p as u64) != 0 => Answer::status(tag, KEYS_E_DENIED),
            Some(p) => Answer::ok(tag, snap.epoch, p as u64),
        }
    }

    fn verify(&mut self, tag: u64, want: u64, count: u64, frame: u64) -> Answer {
        if want == 0 || want > purpose::ALL as u64 || count as usize > MAX_CERTS {
            return Answer::status(tag, KEYS_E_BAD_FRAME);
        }
        let mut buf = [0u8; FRAME_LEN];
        if let Err(s) = self.read(frame, &mut buf) {
            return Answer::status(tag, s);
        }
        let Some(f) = VerifyFrame::decode(&buf) else {
            return Answer::status(tag, KEYS_E_BAD_FRAME);
        };
        let (want, count) = (want as u32, count as usize);
        let snap = self.snap.clone();
        let list = RevokedList(&snap.revoked);
        let now = self.clock.now();

        let verdict = if count == 0 {
            let ctx = snap.context(now.unwrap_or(u64::MAX), &list);
            if f.signer == [0; 32] {
                // An unnamed signer: whichever active anchor it is.
                verify_any_anchor(&ctx, &snap.anchors, want, &f.msg, &f.sig)
            } else {
                verify_anchor_direct(&ctx, &snap.anchors, &KeyId(f.signer), want, &f.msg, &f.sig)
            }
        } else {
            let Some(now) = now else {
                return Answer::status(tag, KEYS_E_NO_CLOCK);
            };
            let ctx = snap.context(now, &list);
            let leaf = match Cert::from_bytes(&f.certs[..CERT_LEN]) {
                Ok(c) => c,
                Err(e) => return Answer::status(tag, status_of(e)),
            };
            let mut h = Sha256::new();
            h.update(want.to_le_bytes());
            h.update([count as u8]);
            h.update(&f.certs[..count * CERT_LEN]);
            let key: [u8; 32] = h.finalize().into();
            let chain = match self.cache.get(snap.epoch, &key, now) {
                Some(v) => Ok(v),
                None => {
                    let mut rest = Vec::new();
                    for i in 1..count {
                        match Cert::from_bytes(&f.certs[i * CERT_LEN..(i + 1) * CERT_LEN]) {
                            Ok(c) => rest.push(c),
                            Err(e) => return Answer::status(tag, status_of(e)),
                        }
                    }
                    let v = verify_chain(&ctx, &snap.anchors, &leaf, &rest, want);
                    if let Ok(v) = v {
                        self.cache.put(snap.epoch, key, v);
                    }
                    v
                }
            };
            // The data signature is never cached: the digest is new every time.
            chain.and_then(|v| verify_message(&leaf.pubkey, &f.msg, &f.sig).map(|_| v))
        };
        match verdict {
            Ok(v) => Answer::ok(tag, snap.epoch, v.allowed as u64 | (v.via_dev as u64) << 32),
            Err(e) => Answer::status(tag, status_of(e)),
        }
    }

    // -- changes -----------------------------------------------------------

    fn devmode_set(&mut self, badge: u64, tag: u64, on: u64, count: u64, proof: u64) -> Answer {
        if on > 1 || count as usize > MAX_CERTS {
            return Answer::status(tag, KEYS_E_BAD_FRAME);
        }
        let snap = self.snap.clone();
        // An administrator's door may switch the mode off without a proof.
        if proof == VOID_CAP {
            if on == 0 && badge & KEYS_BADGE_ADMIN != 0 {
                if snap.devmode {
                    let mut next = (*snap).clone();
                    next.devmode = false;
                    self.publish(next, KEYS_EVENT_DEVMODE << 32);
                }
                return Answer::ok(tag, self.snap.epoch, 0);
            }
            return Answer::status(tag, KEYS_E_DENIED);
        }
        // No platform key yet (it is generated at install): there is no
        // device a statement could be bound to, so none is accepted.
        if snap.device == KeyId([0; 32]) {
            return Answer::status(tag, KEYS_E_DENIED);
        }
        let mut buf = [0u8; FRAME_LEN];
        if let Err(s) = self.read(proof, &mut buf) {
            return Answer::status(tag, s);
        }
        let Some(p) = DevModeProof::decode(&buf) else {
            return Answer::status(tag, KEYS_E_BAD_FRAME);
        };
        let stmt = match DevModeStatement::from_bytes(&p.statement) {
            Ok(s) => s,
            Err(e) => return Answer::status(tag, status_of(e)),
        };
        // A statement needs the wall clock (its expiry): fail closed.
        let Some(now) = self.clock.now() else {
            return Answer::status(tag, KEYS_E_NO_CLOCK);
        };
        let list = RevokedList(&snap.revoked);
        let ctx = snap.context(now, &list);
        let certs = if count == 0 {
            None
        } else {
            let mut v = Vec::new();
            for i in 0..count as usize {
                match Cert::from_bytes(&p.certs[i * CERT_LEN..(i + 1) * CERT_LEN]) {
                    Ok(c) => v.push(c),
                    Err(e) => return Answer::status(tag, status_of(e)),
                }
            }
            Some(v)
        };
        let signer = certs.as_ref().map(|v| (&v[0], &v[1..]));
        let asked = match stmt.verify(&ctx, &snap.anchors, signer, &snap.device, snap.last_nonce) {
            Ok(on) => on,
            Err(e) => return Answer::status(tag, status_of(e)),
        };
        if asked != (on == 1) {
            return Answer::status(tag, KEYS_E_BAD_FRAME);
        }
        let mut next = (*snap).clone();
        next.devmode = asked;
        next.last_nonce = stmt.nonce;
        self.publish(next, KEYS_EVENT_DEVMODE << 32 | asked as u64);
        Answer::ok(tag, self.snap.epoch, asked as u64)
    }

    fn anchor_add(&mut self, tag: u64, cert_frame: u64) -> Answer {
        let mut buf = [0u8; CERT_LEN];
        if let Err(s) = self.read(cert_frame, &mut buf) {
            return Answer::status(tag, s);
        }
        let cert = match Cert::from_bytes(&buf) {
            Ok(c) => c,
            Err(e) => return Answer::status(tag, status_of(e)),
        };
        let Some(now) = self.clock.now() else {
            return Answer::status(tag, KEYS_E_NO_CLOCK);
        };
        let snap = self.snap.clone();
        let list = RevokedList(&snap.revoked);
        let ctx = snap.context(now, &list);
        let Some(issuer) = snap.anchors.iter().find(|a| a.id == cert.issuer_id).copied() else {
            return Answer::status(tag, KEYS_E_NO_KEY);
        };
        // The issuer must be in force, certify (CA) and rotate (KEY_ROTATE).
        if !anchor_active(&ctx, &issuer) {
            return Answer::status(tag, KEYS_E_NO_KEY);
        }
        if issuer.purpose & purpose::KEY_ROTATE == 0 {
            return Answer::status(tag, KEYS_E_DENIED);
        }
        let verdict = match verify_chain(&ctx, &snap.anchors, &cert, &[], 0) {
            Ok(v) => v,
            Err(e) => return Answer::status(tag, status_of(e)),
        };
        if snap.anchors.iter().any(|a| a.id == cert.subject_id) {
            return Answer::status(tag, KEYS_E_EXISTS);
        }
        if snap.anchors.len() >= MAX_ANCHORS {
            return Answer::status(tag, KEYS_E_FULL);
        }
        // The new anchor holds what the certificate says, narrowed by the
        // issuer's: a certificate can never add DEV or KEY_ROTATE.
        let granted = verdict.allowed;
        let path_len = if granted & purpose::CA == 0 {
            0
        } else if issuer.path_len == 255 {
            cert.path_len
        } else if issuer.path_len == 0 {
            // The issuer allows no CA below it.
            return Answer::status(tag, KEYS_E_BAD_CERT);
        } else {
            cert.path_len.min(issuer.path_len - 1)
        };
        let mut next = (*snap).clone();
        next.anchors.push(Anchor {
            id: cert.subject_id,
            alg: ALG_ED25519,
            pubkey: cert.pubkey,
            purpose: granted,
            not_after: cert.not_after,
            path_len,
        });
        self.publish(next, KEYS_EVENT_ANCHORS << 32 | cert.subject_id.short() & 0xFFFF_FFFF);
        Answer::ok(tag, self.snap.epoch, granted as u64)
    }

    fn anchor_revoke(&mut self, badge: u64, tag: u64, short: u64) -> Answer {
        if badge & KEYS_BADGE_ADMIN == 0 {
            return Answer::status(tag, KEYS_E_DENIED);
        }
        let snap = self.snap.clone();
        let Some(anchor) = snap.anchors.iter().find(|a| a.id.short() == short) else {
            return Answer::status(tag, KEYS_E_NO_KEY);
        };
        if !snap.revoked.contains(&anchor.id) {
            let mut next = (*snap).clone();
            next.revoked.push(anchor.id);
            self.publish(next, KEYS_EVENT_REVOKED << 32 | short & 0xFFFF_FFFF);
        }
        Answer::ok(tag, self.snap.epoch, 0)
    }
}
