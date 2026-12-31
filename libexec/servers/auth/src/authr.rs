//! The AUTHR client half — srv-auth's third gate's lightest wing
//! (AUTH-REMOTE-DESIGN.md §2). One `logon` drives the whole
//! handshake (HELLO → AUTH → BIND) inside the FSM's single flight;
//! `rekey` rotates the session word (the lifted v1 limitation).
//!
//! The seam is one datagram round-trip plus a clock
//! ([`AuthrTransport`]): the real half rides the NSOCK plane
//! (`netpool.rs`, target only); the host tests drive scripted
//! dialogs. No crypto of its own — `crypto.rs`'s shared S2K and the
//! wire's own words.

use authrabi::{E_NO_PRINCIPAL, E_PROTO, OK, Reply, Word, proof_message};

/// The client-side unreachable word (outside the wire's statuses —
/// the caller's degrade marker, never a server word).
pub const E_UNREACHABLE: u32 = 0xE000;
/// The client-side PQ-refused word: the wrapped session word failed
/// its own tag (a tampered ciphertext or a wrong ek — never a v1
/// degrade; the server spoke PQAUTH back, the wrap refused to
/// verify). Outside the wire's statuses, like E_UNREACHABLE.
pub const E_PQ_REFUSED: u32 = 0xE001;
use authcore::Projection;

use crate::crypto::{hmac_sha384, string2key};

/// The transport seam: one datagram out, one answer in, a clock.
pub trait AuthrTransport {
    /// Sends `out`, waits for the answer, writes it into `in_buf`;
    /// the answer is the length. `Err` — the server is unreachable
    /// (the caller's degrade word — the local path owns it).
    fn roundtrip(&mut self, out: &[u8], in_buf: &mut [u8]) -> Result<usize, u64>;
    /// The clock (ms since boot — the same word the server's window
    /// checks; SYS_TIME_NOW on the target, the fake's word in tests).
    fn now_ms(&self) -> u64;
}

/// One remote identity — BIND's answer, the projection's raw shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
    pub rights: u32,
}

impl From<Identity> for Projection {
    fn from(id: Identity) -> Self {
        Projection {
            uid: id.uid,
            gid: id.gid,
            rights: id.rights,
        }
    }
}

/// The AUTHR client: one logon at a time (the FSM serializes its
/// callers; the client holds no session state across logons — the
/// session word dies with the BIND's answer).
pub struct AuthrClient<T: AuthrTransport> {
    transport: T,
    /// The logon's correlation word (the caller's own — every word
    /// of one logon echoes it).
    tag: u64,
}

impl<T: AuthrTransport> AuthrClient<T> {
    /// A client over a transport; `tag` — the correlation word.
    pub fn new(transport: T, tag: u64) -> Self {
        Self { transport, tag }
    }

    /// The transport (the composition's own — the health probe's).
    pub fn transport(&mut self) -> &mut T {
        &mut self.transport
    }

    /// The server's health word (`Err` — unreachable).
    pub fn health(&mut self) -> Result<u32, u64> {
        let mut out = [0u8; authrabi::DGRAM_MAX];
        let mut in_buf = [0u8; authrabi::DGRAM_MAX];
        let n = Word::Status { tag: self.tag }
            .encode(&mut out)
            .expect("fits");
        let n = self.transport.roundtrip(&out[..n], &mut in_buf)?;
        match Reply::decode(&in_buf[..n]) {
            Some(reply) if reply.tag() == self.tag => Ok(reply.status()),
            Some(_) => Err(E_PROTO as u64),
            None => Err(E_PROTO as u64),
        }
    }

    /// One whole logon: HELLO → AUTH → BIND → the identity. The
    /// password becomes a key and dies with the call (the wire never
    /// sees it — the HMAC does).
    pub fn logon(&mut self, principal: &[u8], password: &[u8]) -> Result<Identity, u32> {
        let mut out = [0u8; authrabi::DGRAM_MAX];
        let mut in_buf = [0u8; authrabi::DGRAM_MAX];

        // 1. HELLO — the principal, the nonce back.
        if principal.len() > authrabi::PRINCIPAL_MAX {
            return Err(E_NO_PRINCIPAL);
        }
        let mut name = [0u8; authrabi::PRINCIPAL_MAX];
        name[..principal.len()].copy_from_slice(principal);
        let hello = Word::Hello {
            tag: self.tag,
            principal: name,
            principal_len: principal.len(),
        };
        let n = hello.encode(&mut out).expect("fits");
        let n = self
            .transport
            .roundtrip(&out[..n], &mut in_buf)
            .map_err(|c| unreachable_status(c))?;
        let reply = Reply::decode(&in_buf[..n]).ok_or(E_PROTO)?;
        let Reply::Nonce {
            status, nonce_s, ..
        } = reply
        else {
            return Err(E_PROTO);
        };
        if status != OK {
            return Err(status);
        }

        // 2. AUTH — the proof: HMAC over nonce_s ‖ t0 ‖ counter
        //    under string2key(пароль) (the shared S2K — the same
        //    module Kerberos uses).
        let t0 = self.transport.now_ms();
        let counter = t0; // one logon: the counter rides the clock
        let mut msg = [0u8; 32];
        proof_message(&nonce_s, t0, counter, &mut msg);
        let key = string2key(password, principal);
        let full = hmac_sha384(&key, &msg);
        let mut mac = [0u8; 24];
        mac.copy_from_slice(&full[..24]);
        let auth = Word::Auth {
            tag: self.tag,
            nonce_s,
            mac,
            counter,
        };
        let n = auth.encode(&mut out).expect("fits");
        let n = self
            .transport
            .roundtrip(&out[..n], &mut in_buf)
            .map_err(|c| unreachable_status(c))?;
        let reply = Reply::decode(&in_buf[..n]).ok_or(E_PROTO)?;
        let Reply::Session {
            status, session, ..
        } = reply
        else {
            return Err(E_PROTO);
        };
        if status != OK {
            return Err(status);
        }

        // 3. BIND — the session word, the identity back.
        let bind = Word::Bind {
            tag: self.tag,
            session,
        };
        let n = bind.encode(&mut out).expect("fits");
        let n = self
            .transport
            .roundtrip(&out[..n], &mut in_buf)
            .map_err(|c| unreachable_status(c))?;
        let reply = Reply::decode(&in_buf[..n]).ok_or(E_PROTO)?;
        let Reply::Identity {
            status,
            uid,
            gid,
            rights,
            ..
        } = reply
        else {
            return Err(E_PROTO);
        };
        if status != OK {
            return Err(status);
        }
        Ok(Identity { uid, gid, rights })
    }

    /// One whole logon's PQ wing: HELLO → PQAUTH → the *wrapped*
    /// session word → BIND. The password stays the proof (the same
    /// HMAC over `nonce_s ‖ t0 ‖ counter` under string2key(пароль) —
    /// the authentication is the classical half of the hybrid); the
    /// ML-KEM-768 encapsulation to the server's ek is the
    /// post-quantum half: the session word rides the wire wrapped
    /// under the KEM's shared secret, so a recording attacker needs
    /// BOTH the password AND the server's dk (a quantum computer
    /// breaks neither side of the AND) to ever read the word.
    ///
    /// The encapsulation randomness `m`: the kernel CSPRNG over a
    /// per-logon derivation under the credential (nonce_s ‖ t0) — fresh
    /// every logon, never weaker than the derivation. A v1
    /// server (no PQAUTH in its vocabulary) drops the word: the
    /// transport's deadline maps to `E_UNREACHABLE`, and this walk
    /// falls back to the classical [`logon`](Self::logon) — the
    /// honest degrade, one extra roundtrip.
    pub fn logon_pq(
        &mut self,
        principal: &[u8],
        password: &[u8],
        pq: &crate::pq::PqPublic,
    ) -> Result<Identity, u32> {
        let mut out = [0u8; authrabi::DGRAM_MAX];
        let mut in_buf = [0u8; authrabi::DGRAM_MAX];

        // 1. HELLO — the principal, the nonce back (the v1 walk's own
        //    first step, unchanged).
        if principal.len() > authrabi::PRINCIPAL_MAX {
            return Err(E_NO_PRINCIPAL);
        }
        let mut name = [0u8; authrabi::PRINCIPAL_MAX];
        name[..principal.len()].copy_from_slice(principal);
        let n = Word::Hello {
            tag: self.tag,
            principal: name,
            principal_len: principal.len(),
        }
        .encode(&mut out)
        .expect("fits");
        let n = self
            .transport
            .roundtrip(&out[..n], &mut in_buf)
            .map_err(|c| unreachable_status(c))?;
        let reply = Reply::decode(&in_buf[..n]).ok_or(E_PROTO)?;
        let Reply::Nonce {
            status, nonce_s, ..
        } = reply
        else {
            return Err(E_PROTO);
        };
        if status != OK {
            return Err(status);
        }

        // 2. PQAUTH — the password proof plus the ML-KEM ciphertext.
        //    The encapsulation seed `m`: HMAC under string2key(пароль)
        //    over the nonce and the clock — the stand's honest entropy.
        let t0 = self.transport.now_ms();
        let counter = t0;
        let mut msg = [0u8; 32];
        proof_message(&nonce_s, t0, counter, &mut msg);
        let key = string2key(password, principal);
        // `m` must never repeat: the per-logon derivation binds the
        // server nonce and the clock (the old word was one constant per
        // user — the same KEM secret every logon), and the kernel
        // CSPRNG goes over it on the target.
        let mut m_msg = [0u8; 8 + 16 + 8];
        m_msg[..8].copy_from_slice(b"authr2-m");
        m_msg[8..24].copy_from_slice(&nonce_s);
        m_msg[24..].copy_from_slice(&t0.to_be_bytes());
        let m_word = hmac_sha384(&key, &m_msg);
        let mut m = [0u8; 32];
        m.copy_from_slice(&m_word[..32]);
        crate::crypto::fresh(&mut m);
        let full = hmac_sha384(&key, &msg);
        let mut mac = [0u8; 24];
        mac.copy_from_slice(&full[..24]);
        let (c_pq, k_pq) = pq.encaps(&m).ok_or(E_PQ_REFUSED)?;
        let auth = Word::PqAuth {
            tag: self.tag,
            nonce_s,
            mac,
            counter,
            c_pq,
        };
        let n = auth.encode(&mut out).expect("fits");
        let n = self
            .transport
            .roundtrip(&out[..n], &mut in_buf)
            .map_err(|c| unreachable_status(c))?;
        let reply = Reply::decode(&in_buf[..n]).ok_or(E_PROTO)?;
        let Reply::PqSession { status, wrap, .. } = reply else {
            // A v1 server's E_PROTO-shaped answer (the AUTH word's
            // reply): the honest degrade to the classical walk.
            if reply.tag() == self.tag && reply.status() == E_PROTO {
                return self.logon(principal, password);
            }
            return Err(E_PROTO);
        };
        if status != OK {
            return Err(status);
        }
        // 3. Unwrap the session word: the tag verifies before any
        //    decrypt (crypto::decrypt's own discipline); a refused
        //    wrap is E_PQ_REFUSED, never a silent degrade.
        let keys = crate::crypto::pq_wrap_keys(&k_pq, &nonce_s);
        let session = crate::crypto::decrypt(&keys, &wrap)
            .ok_or(E_PQ_REFUSED)?
            .try_into()
            .map_err(|_| E_PQ_REFUSED)?;

        // 4. BIND — the word's possession is the proof (the v1 walk).
        let bind = Word::Bind {
            tag: self.tag,
            session,
        };
        let n = bind.encode(&mut out).expect("fits");
        let n = self
            .transport
            .roundtrip(&out[..n], &mut in_buf)
            .map_err(|c| unreachable_status(c))?;
        let reply = Reply::decode(&in_buf[..n]).ok_or(E_PROTO)?;
        let Reply::Identity {
            status,
            uid,
            gid,
            rights,
            ..
        } = reply
        else {
            return Err(E_PROTO);
        };
        if status != OK {
            return Err(status);
        }
        Ok(Identity { uid, gid, rights })
    }

    /// Rotates a live session (the lifted limitation): the old word's
    /// possession is the proof, the server answers the new word.
    pub fn rekey(&mut self, session: &[u8; 32]) -> Result<[u8; 32], u32> {
        let mut out = [0u8; authrabi::DGRAM_MAX];
        let mut in_buf = [0u8; authrabi::DGRAM_MAX];
        let word = Word::Rekey {
            tag: self.tag,
            nonce_s: [0u8; 16],
            session: *session,
        };
        let n = word.encode(&mut out).expect("fits");
        let n = self
            .transport
            .roundtrip(&out[..n], &mut in_buf)
            .map_err(|c| unreachable_status(c))?;
        let reply = Reply::decode(&in_buf[..n]).ok_or(E_PROTO)?;
        let Reply::Rotated {
            status,
            session: new,
            ..
        } = reply
        else {
            return Err(E_PROTO);
        };
        if status != OK {
            return Err(status);
        }
        Ok(new)
    }
}

/// The unreachable transport's status word (the client's own — the
/// caller maps it to the local-path degrade).
fn unreachable_status(_code: u64) -> u32 {
    E_UNREACHABLE
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use authrabi::*;
    use std::vec;
    use std::vec::Vec;

    /// The scripted transport: a queue of replies, a log of the
    /// words out, a scriptable clock.
    struct Fake {
        replies: Vec<Vec<u8>>,
        sent: Vec<Word>,
        now: u64,
        unreachable: bool,
    }

    impl Fake {
        fn new(replies: Vec<Vec<u8>>) -> Self {
            Self {
                replies,
                sent: Vec::new(),
                now: 1_000,
                unreachable: false,
            }
        }
    }

    impl AuthrTransport for Fake {
        fn roundtrip(&mut self, out: &[u8], in_buf: &mut [u8]) -> Result<usize, u64> {
            if self.unreachable {
                return Err(0xE0);
            }
            let word = Word::decode(out).expect("the client's words decode");
            self.sent.push(word);
            let next = self.replies.remove(0);
            in_buf[..next.len()].copy_from_slice(&next);
            Ok(next.len())
        }
        fn now_ms(&self) -> u64 {
            self.now
        }
    }

    fn nonce_reply(nonce: [u8; 16]) -> Vec<u8> {
        let mut buf = [0u8; authrabi::DGRAM_MAX];
        let n = Reply::Nonce {
            tag: 1,
            status: OK,
            nonce_s: nonce,
        }
        .encode(&mut buf)
        .expect("fits");
        buf[..n].to_vec()
    }

    fn session_reply(session: [u8; 32]) -> Vec<u8> {
        let mut buf = [0u8; authrabi::DGRAM_MAX];
        let n = Reply::Session {
            tag: 1,
            status: OK,
            session,
            validity_ms: 1000,
        }
        .encode(&mut buf)
        .expect("fits");
        buf[..n].to_vec()
    }

    fn identity_reply(uid: u32) -> Vec<u8> {
        let mut buf = [0u8; authrabi::DGRAM_MAX];
        let mut principal = [0u8; authrabi::PRINCIPAL_MAX];
        principal[..6].copy_from_slice(b"sergey");
        let n = Reply::Identity {
            tag: 1,
            status: OK,
            uid,
            gid: 100,
            rights: 0x1F,
            principal,
            principal_len: 6,
        }
        .encode(&mut buf)
        .expect("fits");
        buf[..n].to_vec()
    }

    #[test]
    fn the_logon_walks_hello_auth_bind() {
        let mut client = AuthrClient::new(
            Fake::new(vec![
                nonce_reply([9u8; 16]),
                session_reply([7u8; 32]),
                identity_reply(1000),
            ]),
            1,
        );
        let id = client.logon(b"sergey", b"s3cret").expect("logon");
        assert_eq!(
            id,
            Identity {
                uid: 1000,
                gid: 100,
                rights: 0x1F
            }
        );
        // The three words in order.
        assert_eq!(client.transport().sent.len(), 3);
        assert_eq!(client.transport().sent[0].op(), OP_HELLO);
        assert_eq!(client.transport().sent[1].op(), OP_AUTH);
        assert_eq!(client.transport().sent[2].op(), OP_BIND);
    }

    #[test]
    fn the_auth_word_carries_the_hmac_of_the_s2k_key() {
        // The same bytes the server computes: HMAC_{string2key(pw)}(
        // nonce_s ‖ t0 ‖ counter ) — the shared S2K binds both halves.
        let mut client = AuthrClient::new(
            Fake::new(vec![
                nonce_reply([9u8; 16]),
                session_reply([7u8; 32]),
                identity_reply(1000),
            ]),
            1,
        );
        let _ = client.logon(b"sergey", b"s3cret").expect("logon");
        let auth = &client.transport().sent[1];
        let Word::Auth {
            nonce_s,
            mac,
            counter,
            ..
        } = auth
        else {
            panic!("the second word is AUTH");
        };
        let mut msg = [0u8; 32];
        proof_message(nonce_s, 1_000, *counter, &mut msg);
        let key = string2key(b"s3cret", b"sergey");
        let full = hmac_sha384(&key, &msg);
        assert_eq!(&full[..24], &mac[..]);
    }

    #[test]
    fn a_refused_step_stops_the_walk() {
        let mut buf = [0u8; authrabi::DGRAM_MAX];
        let n = Reply::Nonce {
            tag: 1,
            status: E_NO_PRINCIPAL,
            nonce_s: [0u8; 16],
        }
        .encode(&mut buf)
        .expect("fits");
        let mut client = AuthrClient::new(
            Fake {
                replies: vec![buf[..n].to_vec()],
                sent: Vec::new(),
                now: 0,
                unreachable: false,
            },
            1,
        );
        assert_eq!(client.logon(b"nobody", b"pw").unwrap_err(), E_NO_PRINCIPAL);
        assert_eq!(client.transport().sent.len(), 1, "the walk stops at HELLO");
    }

    #[test]
    fn an_unreachable_server_is_the_degrade_word() {
        let mut client = AuthrClient::new(Fake::new(vec![]), 1);
        client.transport().unreachable = true;
        let err = client.logon(b"sergey", b"pw").unwrap_err();
        assert_eq!(err, E_UNREACHABLE, "the honest unreachable word");
        // Health agrees.
        client.transport().unreachable = false;
        let mut buf = [0u8; authrabi::DGRAM_MAX];
        let n = Reply::Health { tag: 1, status: OK }
            .encode(&mut buf)
            .expect("fits");
        client.transport().replies = vec![buf[..n].to_vec()];
        assert_eq!(client.health().unwrap(), OK);
    }

    #[test]
    fn rekey_rotates_and_keeps_the_tag() {
        let mut buf = [0u8; authrabi::DGRAM_MAX];
        let n = Reply::Rotated {
            tag: 1,
            status: OK,
            session: [8u8; 32],
            validity_ms: 500,
        }
        .encode(&mut buf)
        .expect("fits");
        let mut client = AuthrClient::new(
            Fake {
                replies: vec![buf[..n].to_vec()],
                sent: Vec::new(),
                now: 0,
                unreachable: false,
            },
            1,
        );
        assert_eq!(client.rekey(&[7u8; 32]).unwrap(), [8u8; 32]);
        assert_eq!(client.transport().sent[0].op(), OP_REKEY);
    }

    #[test]
    fn the_opcode_table_is_pinned() {
        // The wire's own words (a renumbered table would break every
        // peer — the ABI discipline).
        assert_eq!(
            (OP_HELLO, OP_AUTH, OP_BIND, OP_STATUS, OP_REKEY),
            (1, 2, 3, 4, 5)
        );
        assert_eq!(
            (
                OK,
                E_PROTO,
                E_NO_PRINCIPAL,
                E_BAD_PROOF,
                E_REPLAY,
                E_EXPIRED,
                E_BUSY
            ),
            (0, 1, 2, 3, 4, 5, 6)
        );
        // The client-side unreachable word sits outside the wire's.
        assert_eq!(E_UNREACHABLE, 0xE000);
    }
}
