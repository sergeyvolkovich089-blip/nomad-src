//! The reference AUTHR server half — the smoke's own cred authority
//! (AUTH-REMOTE-DESIGN.md §2): the same record shape the local
//! FixedStore holds, plus the nonce book and the session table. A
//! host module (the smoke drives it over an in-memory transport
//! pair); its own task on the wire is the QEMU round's composition.
//!
//! The stored credential is the **derived base key**
//! (`string2key(пароль, principal)` — RFC 8009's S2K), never the
//! password: the proof is an HMAC, the password never rests here.
//! Session words are HKDF of the base key and fresh nonces; the
//! replay discipline is the nonce's single use, the counter's
//! monotone window (±5 min, the documented clock limit) and the
//! word's own expiry.

extern crate alloc;

use crate::crypto::{KEY_LEN, hmac_sha384, string2key};
use crate::pq::PqServer;
use alloc::vec::Vec;
use authrabi::{
    E_BAD_PROOF, E_BUSY, E_EXPIRED, E_NO_PRINCIPAL, E_REPLAY, OK, PRINCIPAL_MAX, Reply, Word,
    proof_message,
};
use sha2::Sha384;

/// The nonce book's bound (pending HELLOs).
const PENDING_MAX: usize = 8;
/// The session table's bound.
const SESSIONS_MAX: usize = 8;
/// The replay window (ms) — the honest ±5 min clock limit.
pub const REPLAY_WINDOW_MS: u64 = 300_000;
/// A session's validity (ms).
pub const SESSION_VALIDITY_MS: u64 = 3_600_000;

/// One user record: the principal, the identity, the derived base
/// key (never the password).
struct Rec {
    name: [u8; PRINCIPAL_MAX],
    len: usize,
    uid: u32,
    gid: u32,
    rights: u32,
    key: [u8; KEY_LEN],
}

/// One pending HELLO: the principal, its single-use nonce, expiry.
struct Pending {
    name: [u8; PRINCIPAL_MAX],
    len: usize,
    nonce_s: [u8; 16],
    expiry: u64,
}

/// One live session: the word's possession is the proof.
struct Session {
    word: [u8; 32],
    uid: u32,
    gid: u32,
    rights: u32,
    expiry: u64,
}

/// The reference server.
pub struct AuthremServer {
    users: Vec<Rec>,
    pending: [Option<Pending>; PENDING_MAX],
    sessions: [Option<Session>; SESSIONS_MAX],
    /// The nonce mill's seed (the composition's own secret; the
    /// smoke's is the bootcfg value).
    seed: [u8; 32],
    /// The mill's monotone word.
    mill: u64,
    /// The post-quantum half: the server's ML-KEM-768 key pair, none
    /// until the composition seeds it (`auth.pqseed`) — a seedless
    /// server answers PQAUTH with E_PROTO (the v1 shape; the client
    /// degrades to the classical walk).
    pq: Option<PqServer>,
}

impl AuthremServer {
    /// A server over a nonce seed.
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            users: Vec::new(),
            pending: [const { None }; PENDING_MAX],
            sessions: [const { None }; SESSIONS_MAX],
            seed,
            mill: 0,
            pq: None,
        }
    }

    /// Arms the PQ half: the seed's ML-KEM key pair (the facts page's
    /// `auth.pqseed` — 64 hex-encoded bytes; the boot's own word).
    pub fn enable_pq(&mut self, seed: &[u8; 64]) {
        self.pq = Some(PqServer::from_seed(seed));
    }

    /// Adds a user (the password becomes the base key here and dies).
    pub fn add(
        &mut self,
        name: &[u8],
        password: &[u8],
        uid: u32,
        gid: u32,
        rights: u32,
    ) -> Result<(), ()> {
        if name.len() > PRINCIPAL_MAX || name.is_empty() {
            return Err(());
        }
        let mut rec_name = [0u8; PRINCIPAL_MAX];
        rec_name[..name.len()].copy_from_slice(name);
        self.users.push(Rec {
            name: rec_name,
            len: name.len(),
            uid,
            gid,
            rights,
            key: string2key(password, name),
        });
        Ok(())
    }

    /// The server's nonce mill: HKDF-shaped, monotone (never repeats
    /// within a seed), with the kernel CSPRNG over it on the target —
    /// unpredictable even when the seed is the smoke's constant.
    fn next_nonce(&mut self) -> [u8; 16] {
        self.mill = self.mill.wrapping_add(1);
        let mut msg = alloc::vec::Vec::with_capacity(8 + 8);
        msg.extend_from_slice(b"authr-nonce");
        msg.extend_from_slice(&self.mill.to_be_bytes());
        let tag = hmac_sha384(&self.seed, &msg);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&tag[..16]);
        crate::crypto::fresh(&mut nonce);
        nonce
    }

    /// The session word: HKDF-SHA-384 of the base key over the
    /// nonce and the mill's word (the brief's derivation, keyed on
    /// the secret the wire never carries).
    fn session_word(key: &[u8; KEY_LEN], nonce_s: &[u8; 16], mill: u64) -> [u8; 32] {
        let mut salt = [0u8; 24];
        salt[..16].copy_from_slice(nonce_s);
        salt[16..].copy_from_slice(&mill.to_be_bytes());
        let hk = hkdf::Hkdf::<Sha384>::new(Some(&salt), key);
        let mut okm = [0u8; 32];
        hk.expand(b"authr-session", &mut okm)
            .expect("32 is sha384-legal");
        okm
    }

    /// The REKEY rotation: the old word's HKDF over the fresh nonce.
    fn rotate_word(old: &[u8; 32], nonce_s: &[u8; 16]) -> [u8; 32] {
        let mut salt = [0u8; 16];
        salt.copy_from_slice(nonce_s);
        let hk = hkdf::Hkdf::<Sha384>::new(Some(&salt), old);
        let mut okm = [0u8; 32];
        hk.expand(b"authr-rekey", &mut okm)
            .expect("32 is sha384-legal");
        okm
    }

    fn find_user(&self, name: &[u8; PRINCIPAL_MAX], len: usize) -> Option<&Rec> {
        self.users
            .iter()
            .find(|r| r.len == len && r.name[..len] == name[..len])
    }

    fn session_slot(&mut self, now: u64) -> Option<usize> {
        // Expired sessions go first (the table's own recycle).
        for (i, s) in self.sessions.iter().enumerate() {
            if s.as_ref().map(|s| s.expiry <= now).unwrap_or(false) {
                self.sessions[i] = None;
                return Some(i);
            }
        }
        self.sessions.iter().position(|s| s.is_none())
    }

    /// Serves one word; `now_ms` — the server's clock (the fake's
    /// word in the smoke, TIME_NOW's on the target).
    pub fn handle(&mut self, word: &Word, now_ms: u64) -> Reply {
        match word {
            Word::Status { tag } => Reply::Health {
                tag: *tag,
                status: OK,
            },
            Word::Hello {
                tag,
                principal,
                principal_len,
            } => {
                if self.find_user(principal, *principal_len).is_none() {
                    return Reply::Nonce {
                        tag: *tag,
                        status: E_NO_PRINCIPAL,
                        nonce_s: [0u8; 16],
                    };
                }
                let Some(slot) = self.pending.iter().position(|p| p.is_none()) else {
                    return Reply::Nonce {
                        tag: *tag,
                        status: E_BUSY,
                        nonce_s: [0u8; 16],
                    };
                };
                let nonce_s = self.next_nonce();
                self.pending[slot] = Some(Pending {
                    name: *principal,
                    len: *principal_len,
                    nonce_s,
                    expiry: now_ms.saturating_add(REPLAY_WINDOW_MS),
                });
                Reply::Nonce {
                    tag: *tag,
                    status: OK,
                    nonce_s,
                }
            }
            Word::Auth {
                tag,
                nonce_s,
                mac,
                counter,
            }
            | Word::PqAuth {
                tag,
                nonce_s,
                mac,
                counter,
                ..
            } => {
                // The PQ ciphertext, out of the scrutinee before the
                // session word shadows the name (an honest local).
                let c_pq = if let Word::PqAuth { c_pq, .. } = word {
                    Some(*c_pq)
                } else {
                    None
                };
                // The nonce's single use: spent here whatever comes.
                let slot = self
                    .pending
                    .iter()
                    .position(|p| p.as_ref().map(|p| p.nonce_s == *nonce_s).unwrap_or(false));
                let Some(slot) = slot else {
                    return Reply::Session {
                        tag: *tag,
                        status: E_REPLAY,
                        session: [0u8; 32],
                        validity_ms: 0,
                    };
                };
                let pending = self.pending[slot].take().expect("just found");
                if pending.expiry <= now_ms {
                    return Reply::Session {
                        tag: *tag,
                        status: E_EXPIRED,
                        session: [0u8; 32],
                        validity_ms: 0,
                    };
                }
                // The clock window: the counter rides the client's
                // clock (t0) — the ±5 min limit's own word.
                let t0 = *counter;
                if t0.abs_diff(now_ms) > REPLAY_WINDOW_MS {
                    return Reply::Session {
                        tag: *tag,
                        status: E_EXPIRED,
                        session: [0u8; 32],
                        validity_ms: 0,
                    };
                }
                let rec = self
                    .find_user(&pending.name, pending.len)
                    .map(|r| (r.key, r.uid, r.gid, r.rights));
                let Some((key, uid, gid, rights)) = rec else {
                    return Reply::Session {
                        tag: *tag,
                        status: E_NO_PRINCIPAL,
                        session: [0u8; 32],
                        validity_ms: 0,
                    };
                };
                // The proof: HMAC over nonce_s ‖ t0 ‖ counter under
                // the base key (the client's own bytes).
                let mut msg = [0u8; 32];
                proof_message(nonce_s, t0, *counter, &mut msg);
                let full = hmac_sha384(&key, &msg);
                let mut diff = 0u8;
                for i in 0..24 {
                    diff |= full[i] ^ mac[i];
                }
                if diff != 0 {
                    return Reply::Session {
                        tag: *tag,
                        status: E_BAD_PROOF,
                        session: [0u8; 32],
                        validity_ms: 0,
                    };
                }
                // The session word + the slot.
                let Some(slot) = self.session_slot(now_ms) else {
                    return Reply::Session {
                        tag: *tag,
                        status: E_BUSY,
                        session: [0u8; 32],
                        validity_ms: 0,
                    };
                };
                let word = Self::session_word(&key, nonce_s, self.mill);
                self.sessions[slot] = Some(Session {
                    word,
                    uid,
                    gid,
                    rights,
                    expiry: now_ms.saturating_add(SESSION_VALIDITY_MS),
                });
                // The PQ half: the word rides wrapped under the KEM's
                // shared secret — the plaintext `Reply::Session` shape
                // stays the v1 answer for classical clients only.
                if let (Some(c_pq), Some(pq)) = (c_pq, self.pq.as_ref()) {
                    let k_pq = pq.decaps(&c_pq);
                    let keys = crate::crypto::pq_wrap_keys(&k_pq, nonce_s);
                    // The confounder: the server's own mill-word HMAC
                    // (deterministic — the wrap's secrecy is the KEM's
                    // shared secret, not the confounder).
                    let mut cf_msg = alloc::vec::Vec::with_capacity(24);
                    cf_msg.extend_from_slice(b"authr2-cf");
                    cf_msg.extend_from_slice(&self.mill.to_be_bytes());
                    let cf_full = hmac_sha384(&key, &cf_msg);
                    let mut confounder = [0u8; 16];
                    confounder.copy_from_slice(&cf_full[..16]);
                    let wrap = crate::crypto::encrypt(&keys, &confounder, &word);
                    let mut w = [0u8; authrabi::PQ_WRAP];
                    w.copy_from_slice(&wrap[..authrabi::PQ_WRAP]);
                    return Reply::PqSession {
                        tag: *tag,
                        status: OK,
                        wrap: w,
                        validity_ms: SESSION_VALIDITY_MS,
                    };
                }
                Reply::Session {
                    tag: *tag,
                    status: OK,
                    session: word,
                    validity_ms: SESSION_VALIDITY_MS,
                }
            }
            Word::Bind { tag, session } => {
                // The word's possession is the proof; the expiry is
                // the word's own.
                let mut found = None;
                for (i, s) in self.sessions.iter().enumerate() {
                    let Some(s) = s else { continue };
                    if s.word == *session {
                        if s.expiry <= now_ms {
                            self.sessions[i] = None; // expired: spent
                            break;
                        }
                        found = Some((i, s.uid, s.gid, s.rights));
                        break;
                    }
                }
                let Some((_, uid, gid, rights)) = found else {
                    return identity_refused(*tag);
                };
                let mut principal = [0u8; PRINCIPAL_MAX];
                let len = 0; // the identity rides without the name (the
                // client knows its own principal)
                let _ = &mut principal;
                Reply::Identity {
                    tag: *tag,
                    status: OK,
                    uid,
                    gid,
                    rights,
                    principal,
                    principal_len: len,
                }
            }
            Word::Rekey { tag, session, .. } => {
                let mut live = None;
                for (i, s) in self.sessions.iter().enumerate() {
                    let Some(s) = s else { continue };
                    if s.word == *session {
                        if s.expiry <= now_ms {
                            self.sessions[i] = None;
                            break;
                        }
                        live = Some(i);
                        break;
                    }
                }
                let Some(i) = live else {
                    return Reply::Rotated {
                        tag: *tag,
                        status: E_EXPIRED,
                        session: [0u8; 32],
                        validity_ms: 0,
                    };
                };
                // Rotate: the old word dies, the new one renews the
                // expiry (possession of the old is the whole proof).
                let nonce_s = self.next_nonce();
                let new = Self::rotate_word(session, &nonce_s);
                let expiry = now_ms.saturating_add(SESSION_VALIDITY_MS);
                if let Some(s) = self.sessions[i].as_mut() {
                    s.word = new;
                    s.expiry = expiry;
                }
                Reply::Rotated {
                    tag: *tag,
                    status: OK,
                    session: new,
                    validity_ms: SESSION_VALIDITY_MS,
                }
            }
        }
    }
}

fn identity_refused(tag: u64) -> Reply {
    Reply::Identity {
        tag,
        status: E_BAD_PROOF,
        uid: 0,
        gid: 0,
        rights: 0,
        principal: [0u8; PRINCIPAL_MAX],
        principal_len: 0,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use authrabi::E_PROTO;

    use super::*;
    

    /// The paired transport: the smoke's own wire — the client's
    /// word in, the server's reply out (an in-memory pair).
    pub struct PairServer {
        pub server: AuthremServer,
        pub now: u64,
    }

    impl crate::authr::AuthrTransport for PairServer {
        fn roundtrip(&mut self, out: &[u8], in_buf: &mut [u8]) -> Result<usize, u64> {
            let word = Word::decode(out).ok_or(E_PROTO as u64)?;
            let reply = self.server.handle(&word, self.now);
            let mut buf = [0u8; authrabi::DGRAM_MAX];
            let n = reply.encode(&mut buf).ok_or(E_PROTO as u64)?;
            in_buf[..n].copy_from_slice(&buf[..n]);
            Ok(n)
        }
        fn now_ms(&self) -> u64 {
            self.now
        }
    }

    fn server() -> AuthremServer {
        let mut s = AuthremServer::new([1u8; 32]);
        s.add(b"sergey", b"s3cret", 1000, 100, 0x1FF).expect("add");
        s.add(b"marina", b"m0on", 1001, 100, 0x1F).expect("add");
        s
    }

    #[test]
    fn the_pq_logon_walks_the_wire_wrapped() {
        
        use crate::pq::PqPublic;
        let mut server = server();
        server.enable_pq(&[7u8; 64]);
        let ek = server.pq.as_ref().expect("armed").ek();
        let pair = PairServer {
            server,
            now: 10_000,
        };
        let mut client = crate::authr::AuthrClient::new(pair, 5);
        let id = client
            .logon_pq(b"sergey", b"s3cret", &PqPublic { ek })
            .expect("the PQ logon");
        assert_eq!(
            id,
            crate::authr::Identity {
                uid: 1000,
                gid: 100,
                rights: 0x1FF
            }
        );
    }

    #[test]
    fn a_wrong_ek_refuses_the_wrap_never_degrades() {
        use crate::authr::{AuthrClient, E_PQ_REFUSED};
        use crate::pq::PqPublic;
        // The real server, armed with its own seed; the client holds a
        // DIFFERENT server's ek (the facts page lied, or a
        // man-in-the-middle substituted one): the encapsulation's
        // shared secret never matches the decapsulation's, the wrap's
        // tag refuses, and the honest word is E_PQ_REFUSED — never a
        // silent degrade to the plaintext classical walk.
        let mut server = server();
        server.enable_pq(&[9u8; 64]);
        let mut other = AuthremServer::new([3u8; 32]);
        other.enable_pq(&[4u8; 64]);
        let lying_ek = other.pq.as_ref().expect("armed").ek();
        let pair = PairServer {
            server,
            now: 10_000,
        };
        let mut client = AuthrClient::new(pair, 6);
        assert_eq!(
            client
                .logon_pq(b"sergey", b"s3cret", &PqPublic { ek: lying_ek })
                .unwrap_err(),
            E_PQ_REFUSED
        );
    }

    #[test]
    fn the_full_logon_walks_the_wire() {
        use crate::authr::AuthrClient;
        let pair = PairServer {
            server: server(),
            now: 10_000,
        };
        let mut client = AuthrClient::new(pair, 1);
        let id = client.logon(b"sergey", b"s3cret").expect("logon");
        assert_eq!(
            id,
            crate::authr::Identity {
                uid: 1000,
                gid: 100,
                rights: 0x1FF
            }
        );
    }

    #[test]
    fn a_wrong_password_refuses() {
        use crate::authr::AuthrClient;
        let pair = PairServer {
            server: server(),
            now: 10_000,
        };
        let mut client = AuthrClient::new(pair, 2);
        assert_eq!(client.logon(b"sergey", b"wrong").unwrap_err(), E_BAD_PROOF);
    }

    #[test]
    fn a_spent_nonce_refuses_the_replay() {
        let mut s = server();
        let hello = Word::Hello {
            tag: 1,
            principal: name(b"sergey"),
            principal_len: 6,
        };
        let Reply::Nonce { nonce_s, .. } = s.handle(&hello, 10_000) else {
            panic!("hello answers a nonce");
        };
        // The proof, built right (the same bytes the client builds).
        let mut msg = [0u8; 32];
        proof_message(&nonce_s, 10_000, 10_000, &mut msg);
        let key = string2key(b"s3cret", b"sergey");
        let full = hmac_sha384(&key, &msg);
        let mut mac = [0u8; 24];
        mac.copy_from_slice(&full[..24]);
        let auth = Word::Auth {
            tag: 1,
            nonce_s,
            mac,
            counter: 10_000,
        };
        let first = s.handle(&auth, 10_100);
        assert_eq!(first.status(), OK);
        // The replay: the nonce is spent.
        let replay = s.handle(&auth, 10_200);
        assert_eq!(replay.status(), E_REPLAY);
    }

    #[test]
    fn the_clock_window_is_the_documented_five_minutes() {
        let mut s = server();
        let hello = Word::Hello {
            tag: 1,
            principal: name(b"sergey"),
            principal_len: 6,
        };
        let Reply::Nonce { nonce_s, .. } = s.handle(&hello, 100_000) else {
            panic!("hello answers a nonce");
        };
        let mut msg = [0u8; 32];
        // t0 six minutes off (the future side of the window) — the
        // window's own refusal.
        let t0 = 100_000u64.saturating_add(360_000);
        proof_message(&nonce_s, t0, t0, &mut msg);
        let key = string2key(b"s3cret", b"sergey");
        let full = hmac_sha384(&key, &msg);
        let mut mac = [0u8; 24];
        mac.copy_from_slice(&full[..24]);
        let auth = Word::Auth {
            tag: 1,
            nonce_s,
            mac,
            counter: 100_000u64.saturating_add(360_000),
        };
        assert_eq!(s.handle(&auth, 100_000).status(), E_EXPIRED);
    }

    #[test]
    fn rekey_rotates_and_kills_the_old_word() {
        let mut s = server();
        // A live session, in by hand (the walk is tested above).
        let hello = Word::Hello {
            tag: 1,
            principal: name(b"sergey"),
            principal_len: 6,
        };
        let Reply::Nonce { nonce_s, .. } = s.handle(&hello, 1_000) else {
            panic!("hello answers a nonce");
        };
        let mut msg = [0u8; 32];
        proof_message(&nonce_s, 1_000, 1_000, &mut msg);
        let key = string2key(b"s3cret", b"sergey");
        let full = hmac_sha384(&key, &msg);
        let mut mac = [0u8; 24];
        mac.copy_from_slice(&full[..24]);
        let Reply::Session { session, .. } = s.handle(
            &Word::Auth {
                tag: 1,
                nonce_s,
                mac,
                counter: 1_000,
            },
            1_050,
        ) else {
            panic!("auth answers a session");
        };
        // REKEY: the old word's possession rotates it.
        let Reply::Rotated { session: new, .. } = s.handle(
            &Word::Rekey {
                tag: 1,
                nonce_s: [0u8; 16],
                session,
            },
            1_100,
        ) else {
            panic!("rekey answers a rotation");
        };
        assert_ne!(new, session, "the rotation changes the word");
        // The old word is dead.
        let dead = s.handle(&Word::Bind { tag: 1, session }, 1_200);
        assert_eq!(dead.status(), E_BAD_PROOF);
        // The new word is live.
        let live = s.handle(
            &Word::Bind {
                tag: 1,
                session: new,
            },
            1_300,
        );
        assert_eq!(live.status(), OK);
    }

    fn name(bytes: &[u8]) -> [u8; PRINCIPAL_MAX] {
        let mut n = [0u8; PRINCIPAL_MAX];
        n[..bytes.len()].copy_from_slice(bytes);
        n
    }
}
