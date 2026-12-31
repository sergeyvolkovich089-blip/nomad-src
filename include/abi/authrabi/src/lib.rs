//! AUTHR — the port's own remote-credential protocol (UDP/8899),
//! one wire shared by the client half (srv-auth's third gate) and the
//! reference server half (AUTH-REMOTE-DESIGN.md §2). Tag-echo,
//! fixed words, no serializer: the whole datagram is under one page,
//! the frame rides the NSOCK plane all-or-nothing.
//!
//! ## The datagram (fixed words, little-endian)
//!
//! ```text
//! +0   magic "AUTHR1\0\0" (8 bytes)
//! +8   op: 1 HELLO | 2 AUTH | 3 BIND | 4 STATUS | 5 REKEY
//! +16  tag (the correlation echo)
//! +24.. the op's payload (≤ 1448 bytes — one NSOCK frame; the PQ
//! round's PqAuth carries the ML-KEM-768 ciphertext, 1088 bytes)
//! ```
//!
//! ## The handshake (two datagrams)
//!
//! `HELLO(principal)` → the server's nonce. `AUTH(nonce_s,
//! HMAC_k(nonce_s‖t0‖counter))` — the key is `string2key(пароль)`,
//! the same RFC 8009 S2K Kerberos uses — → the session word
//! (`HKDF-SHA-384(nonce_c‖nonce_s)`, never on the wire) + validity.
//! `BIND(session word)` → the identity (`uid/gid/rights`). `REKEY`
//! rotates the session word on a fresh server nonce — the v1
//! limitation lifted (the brief's own clause). STATUS — the server's
//! health word.
//!
//! Replay: the server's nonce is single-use and fresh per HELLO, the
//! counter is monotone per session and survives REKEY.

#![no_std]

use core::fmt::Write as _;

/// The protocol's magic word (the version's own name).
pub const MAGIC: [u8; 8] = *b"AUTHR1\0\0";

/// The protocol's port (the brief's own constant).
pub const PORT: u16 = 8899;

/// The datagram head's fixed bytes (magic + op + tag).
pub const HEAD: usize = 24;
/// The principal's bound (NUL-terminated inside the payload).
pub const PRINCIPAL_MAX: usize = 64;
/// The whole datagram's bound (one NSOCK frame, far under a page).
pub const DGRAM_MAX: usize = 1472;

// ---------------------------------------------------------------------------
// Opcodes and statuses
// ---------------------------------------------------------------------------

/// `HELLO` — begin: the principal, answered with the server's nonce.
pub const OP_HELLO: u8 = 1;
/// `AUTH` — the proof: the server's nonce + the password-derived HMAC.
pub const OP_AUTH: u8 = 2;
/// `BIND` — the session word, answered with the identity.
pub const OP_BIND: u8 = 3;
/// `STATUS` — the health word.
pub const OP_STATUS: u8 = 4;
/// `REKEY` — rotate the session word (the lifted v1 limitation).
pub const OP_REKEY: u8 = 5;
/// `PQAUTH` — the post-quantum proof: `AUTH`'s word plus the ML-KEM
/// ciphertext; the session word rides wrapped under the KEM's shared
/// secret (the PQ round's own word — the wrapped reply never carries
/// it in the clear).
pub const OP_PQAUTH: u8 = 6;

/// The ML-KEM-768 ciphertext's length (FIPS 203: 32(du·k + dv) = 1088).
pub const PQ_CT: usize = 1088;
/// The wrapped session word's length: AES-256-CBC-CS3 of
/// (confounder ‖ word) ‖ truncated HMAC — the RFC 8009 enctype-20
/// shape (48 + 24 = 72).
pub const PQ_WRAP: usize = 72;

/// Success.
pub const OK: u32 = 0;
/// The magic or the op refused (a version disagreement).
pub const E_PROTO: u32 = 1;
/// The principal is nobody's.
pub const E_NO_PRINCIPAL: u32 = 2;
/// The HMAC or the session word refused.
pub const E_BAD_PROOF: u32 = 3;
/// The nonce was spent / the counter replayed.
pub const E_REPLAY: u32 = 4;
/// The session is expired.
pub const E_EXPIRED: u32 = 5;
/// The server's books are full.
pub const E_BUSY: u32 = 6;

// ---------------------------------------------------------------------------
// The word
// ---------------------------------------------------------------------------

/// One side's view of a datagram: decode from the wire, encode to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    /// Begin: the principal asks for a nonce.
    Hello { tag: u64, principal: [u8; PRINCIPAL_MAX], principal_len: usize },
    /// The proof: the server's nonce echo + the HMAC over
    /// `nonce_s ‖ t0 ‖ counter` under `string2key(пароль)`.
    Auth { tag: u64, nonce_s: [u8; 16], mac: [u8; 24], counter: u64 },
    /// The session word's proof (the full 32 bytes ride the word —
    /// the channel is the LAN's own; the word itself never rode
    /// anything else).
    Bind { tag: u64, session: [u8; 32] },
    /// The health probe.
    Status { tag: u64 },
    /// Rotate: the old session word's proof over the fresh nonce.
    Rekey { tag: u64, nonce_s: [u8; 16], session: [u8; 32] },
    /// The PQ proof: AUTH's word plus the ML-KEM-768 ciphertext
    /// (encapsulated to the server's ek; the shared secret folds
    /// into the session word's wrap keys).
    PqAuth {
        tag: u64,
        nonce_s: [u8; 16],
        mac: [u8; 24],
        counter: u64,
        c_pq: [u8; PQ_CT],
    },
}

/// One reply: the tag echo, the status, and the op's answer bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// HELLO's answer: the fresh nonce.
    Nonce { tag: u64, status: u32, nonce_s: [u8; 16] },
    /// AUTH's answer: the session word + its validity (ms).
    Session {
        tag: u64,
        status: u32,
        session: [u8; 32],
        validity_ms: u64,
    },
    /// BIND's answer: the identity the mint rides on.
    Identity {
        tag: u64,
        status: u32,
        uid: u32,
        gid: u32,
        rights: u32,
        principal: [u8; PRINCIPAL_MAX],
        principal_len: usize,
    },
    /// REKEY's answer: the new session word + validity.
    Rotated {
        tag: u64,
        status: u32,
        session: [u8; 32],
        validity_ms: u64,
    },
    /// STATUS's answer: the health word.
    Health { tag: u64, status: u32 },
    /// PQAUTH's answer: the wrapped session word (the RFC 8009 shape
    /// under the ML-KEM shared secret) + its validity (ms).
    PqSession {
        tag: u64,
        status: u32,
        wrap: [u8; PQ_WRAP],
        validity_ms: u64,
    },
}

// ---------------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------------

fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn get_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().expect("4 bytes"))
}

fn get_u64(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(buf[at..at + 8].try_into().expect("8 bytes"))
}

impl Word {
    /// Encodes into `out`; the answer is the datagram's length.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < DGRAM_MAX {
            return None;
        }
        out[..8].copy_from_slice(&MAGIC);
        out[8] = self.op();
        out[9..16].fill(0);
        put_u64(out, 16, self.tag());
        match self {
            Word::Hello { principal, principal_len, .. } => {
                let n = (*principal_len).min(PRINCIPAL_MAX);
                out[HEAD..HEAD + n].copy_from_slice(&principal[..n]);
                out[HEAD + n] = 0;
                Some(HEAD + n + 1)
            }
            Word::Auth { nonce_s, mac, counter, .. } => {
                out[HEAD..HEAD + 16].copy_from_slice(nonce_s);
                out[HEAD + 16..HEAD + 40].copy_from_slice(mac);
                put_u64(out, HEAD + 40, *counter);
                Some(HEAD + 48)
            }
            Word::Bind { session, .. } => {
                out[HEAD..HEAD + 32].copy_from_slice(session);
                Some(HEAD + 32)
            }
            Word::Status { .. } => Some(HEAD),
            Word::Rekey { nonce_s, session, .. } => {
                out[HEAD..HEAD + 16].copy_from_slice(nonce_s);
                out[HEAD + 16..HEAD + 48].copy_from_slice(session);
                Some(HEAD + 48)
            }
            Word::PqAuth { nonce_s, mac, counter, c_pq, .. } => {
                out[HEAD..HEAD + 16].copy_from_slice(nonce_s);
                out[HEAD + 16..HEAD + 40].copy_from_slice(mac);
                put_u64(out, HEAD + 40, *counter);
                out[HEAD + 48..HEAD + 48 + PQ_CT].copy_from_slice(c_pq);
                Some(HEAD + 48 + PQ_CT)
            }
        }
    }

    /// Decodes a datagram; `None` — the magic or the shape refused.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < HEAD || buf[..8] != MAGIC {
            return None;
        }
        let tag = get_u64(buf, 16);
        match buf[8] {
            OP_HELLO => {
                if buf.len() < HEAD + 1 {
                    return None;
                }
                let n = buf[HEAD..].iter().position(|b| *b == 0)? + HEAD;
                let len = n - HEAD;
                if len > PRINCIPAL_MAX || buf.len() < HEAD + len + 1 {
                    return None;
                }
                let mut principal = [0u8; PRINCIPAL_MAX];
                principal[..len].copy_from_slice(&buf[HEAD..HEAD + len]);
                Some(Word::Hello { tag, principal, principal_len: len })
            }
            OP_AUTH => {
                if buf.len() < HEAD + 48 {
                    return None;
                }
                Some(Word::Auth {
                    tag,
                    nonce_s: buf[HEAD..HEAD + 16].try_into().expect("16"),
                    mac: buf[HEAD + 16..HEAD + 40].try_into().expect("24"),
                    counter: get_u64(buf, HEAD + 40),
                })
            }
            OP_BIND => {
                if buf.len() < HEAD + 32 {
                    return None;
                }
                Some(Word::Bind { tag, session: buf[HEAD..HEAD + 32].try_into().expect("32") })
            }
            OP_STATUS => Some(Word::Status { tag }),
            OP_REKEY => {
                if buf.len() < HEAD + 48 {
                    return None;
                }
                Some(Word::Rekey {
                    tag,
                    nonce_s: buf[HEAD..HEAD + 16].try_into().expect("16"),
                    session: buf[HEAD + 16..HEAD + 48].try_into().expect("32"),
                })
            }
            OP_PQAUTH => {
                if buf.len() < HEAD + 48 + PQ_CT {
                    return None;
                }
                Some(Word::PqAuth {
                    tag,
                    nonce_s: buf[HEAD..HEAD + 16].try_into().expect("16"),
                    mac: buf[HEAD + 16..HEAD + 40].try_into().expect("24"),
                    counter: get_u64(buf, HEAD + 40),
                    c_pq: buf[HEAD + 48..HEAD + 48 + PQ_CT]
                        .try_into()
                        .expect("1088"),
                })
            }
            _ => None,
        }
    }

    /// The op byte.
    pub fn op(&self) -> u8 {
        match self {
            Word::Hello { .. } => OP_HELLO,
            Word::Auth { .. } => OP_AUTH,
            Word::Bind { .. } => OP_BIND,
            Word::Status { .. } => OP_STATUS,
            Word::Rekey { .. } => OP_REKEY,
            Word::PqAuth { .. } => OP_PQAUTH,
        }
    }

    /// The correlation tag.
    pub fn tag(&self) -> u64 {
        match self {
            Word::Hello { tag, .. }
            | Word::Auth { tag, .. }
            | Word::Bind { tag, .. }
            | Word::Status { tag, .. }
            | Word::Rekey { tag, .. }
            | Word::PqAuth { tag, .. } => *tag,
        }
    }
}

impl Reply {
    /// Encodes into `out`; the answer is the datagram's length.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < DGRAM_MAX {
            return None;
        }
        out[..8].copy_from_slice(&MAGIC);
        out[9..16].fill(0);
        let (op, tag, status) = self.parts();
        out[8] = op;
        put_u64(out, 16, tag);
        put_u32(out, HEAD, status);
        let mut at = HEAD + 4;
        match self {
            Reply::Nonce { nonce_s, .. } => {
                out[at..at + 16].copy_from_slice(nonce_s);
                at += 16;
            }
            Reply::Session { session, validity_ms, .. }
            | Reply::Rotated { session, validity_ms, .. } => {
                out[at..at + 32].copy_from_slice(session);
                put_u64(out, at + 32, *validity_ms);
                at += 40;
            }
            Reply::Identity { uid, gid, rights, principal, principal_len, .. } => {
                put_u32(out, at, *uid);
                put_u32(out, at + 4, *gid);
                put_u32(out, at + 8, *rights);
                at += 12;
                let n = (*principal_len).min(PRINCIPAL_MAX);
                out[at..at + n].copy_from_slice(&principal[..n]);
                out[at + n] = 0; // the NUL the decode hunts
                at += n + 1;
            }
            Reply::Health { .. } => {}
            Reply::PqSession { wrap, validity_ms, .. } => {
                out[at..at + PQ_WRAP].copy_from_slice(wrap);
                put_u64(out, at + PQ_WRAP, *validity_ms);
                at += PQ_WRAP + 8;
            }
        }
        Some(at)
    }

    /// Decodes a reply datagram.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < HEAD + 4 || buf[..8] != MAGIC {
            return None;
        }
        let tag = get_u64(buf, 16);
        let status = get_u32(buf, HEAD);
        let p = &buf[HEAD + 4..];
        match buf[8] {
            OP_HELLO => {
                if p.len() < 16 {
                    return None;
                }
                Some(Reply::Nonce {
                    tag,
                    status,
                    nonce_s: p[..16].try_into().expect("16"),
                })
            }
            OP_AUTH | OP_REKEY if p.len() >= 40 => {
                let session: [u8; 32] = p[..32].try_into().expect("32");
                let validity_ms = get_u64(p, 32);
                Some(if buf[8] == OP_AUTH {
                    Reply::Session { tag, status, session, validity_ms }
                } else {
                    Reply::Rotated { tag, status, session, validity_ms }
                })
            }
            OP_BIND => {
                if p.len() < 12 {
                    return None;
                }
                let uid = get_u32(p, 0);
                let gid = get_u32(p, 4);
                let rights = get_u32(p, 8);
                let rest = &p[12..];
                let len = rest.iter().position(|b| *b == 0)?;
                if len > PRINCIPAL_MAX {
                    return None;
                }
                let mut principal = [0u8; PRINCIPAL_MAX];
                principal[..len].copy_from_slice(&rest[..len]);
                Some(Reply::Identity { tag, status, uid, gid, rights, principal, principal_len: len })
            }
            OP_STATUS => Some(Reply::Health { tag, status }),
            OP_PQAUTH => {
                if p.len() < PQ_WRAP + 8 {
                    return None;
                }
                Some(Reply::PqSession {
                    tag,
                    status,
                    wrap: p[..PQ_WRAP].try_into().expect("72"),
                    validity_ms: get_u64(p, PQ_WRAP),
                })
            }
            _ => None,
        }
    }

    fn parts(&self) -> (u8, u64, u32) {
        match self {
            Reply::Nonce { tag, status, .. } => (OP_HELLO, *tag, *status),
            Reply::Session { tag, status, .. } => (OP_AUTH, *tag, *status),
            Reply::Identity { tag, status, .. } => (OP_BIND, *tag, *status),
            Reply::Health { tag, status } => (OP_STATUS, *tag, *status),
            Reply::Rotated { tag, status, .. } => (OP_REKEY, *tag, *status),
            Reply::PqSession { tag, status, .. } => (OP_PQAUTH, *tag, *status),
        }
    }

    /// The status word.
    pub fn status(&self) -> u32 {
        self.parts().2
    }

    /// The tag echo.
    pub fn tag(&self) -> u64 {
        self.parts().1
    }
}

/// The AUTH proof's message: `nonce_s ‖ t0 ‖ counter` — both sides
/// build the same bytes (the HMAC's input, `t0` = the AUTH send time
/// in ms — the replay window's anchor).
pub fn proof_message(nonce_s: &[u8; 16], t0_ms: u64, counter: u64, out: &mut [u8; 32]) {
    out[..16].copy_from_slice(nonce_s);
    out[16..24].copy_from_slice(&t0_ms.to_le_bytes());
    out[24..32].copy_from_slice(&counter.to_le_bytes());
}

/// The hex of a small byte slice (no-std's own writer — the log's
/// diagnostics and the tests' words).
pub fn hex(bytes: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0;
    for b in bytes.iter().take(out.len() / 2) {
        let _ = write!(ByteWriter { at: 0, buf: out, len: &mut n }, "{:02x}", b);
    }
    n
}

struct ByteWriter<'a> {
    at: usize,
    buf: &'a mut [u8],
    len: &'a mut usize,
}

impl core::fmt::Write for ByteWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            if self.at >= self.buf.len() {
                return Err(core::fmt::Error);
            }
            self.buf[self.at] = b;
            self.at += 1;
            *self.len += 1;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Host tests: the wire contract pinned round-trip.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn every_word_round_trips() {
        let mut buf = [0u8; DGRAM_MAX];
        let words = [
            Word::Hello {
                tag: 7,
                principal: name(b"sergey"),
                principal_len: 6,
            },
            Word::Auth {
                tag: 8,
                nonce_s: [9u8; 16],
                mac: [3u8; 24],
                counter: 41,
            },
            Word::Bind { tag: 9, session: [5u8; 32] },
            Word::Status { tag: 10 },
            Word::Rekey { tag: 11, nonce_s: [2u8; 16], session: [6u8; 32] },
            Word::PqAuth {
                tag: 12,
                nonce_s: [3u8; 16],
                mac: [4u8; 24],
                counter: 77,
                c_pq: [5u8; PQ_CT],
            },
        ];
        for w in words.iter() {
            let n = w.encode(&mut buf).expect("fits");
            assert_eq!(&buf[..8], &MAGIC);
            assert_eq!(Word::decode(&buf[..n]).expect("decodes"), *w);
        }
    }

    #[test]
    fn every_reply_round_trips() {
        let mut buf = [0u8; DGRAM_MAX];
        let replies = [
            Reply::Nonce { tag: 1, status: OK, nonce_s: [4u8; 16] },
            Reply::Session {
                tag: 2,
                status: OK,
                session: [1u8; 32],
                validity_ms: 3600_000,
            },
            Reply::Identity {
                tag: 3,
                status: OK,
                uid: 1000,
                gid: 1000,
                rights: 0x1FF,
                principal: name(b"sergey"),
                principal_len: 6,
            },
            Reply::Health { tag: 4, status: OK },
            Reply::Rotated {
                tag: 5,
                status: OK,
                session: [7u8; 32],
                validity_ms: 1800_000,
            },
            Reply::PqSession {
                tag: 6,
                status: OK,
                wrap: [9u8; PQ_WRAP],
                validity_ms: 900_000,
            },
        ];
        for r in replies.iter() {
            let n = r.encode(&mut buf).expect("fits");
            assert_eq!(Reply::decode(&buf[..n]).expect("decodes"), *r);
            assert_eq!(r.status(), OK);
        }
    }

    #[test]
    fn a_refused_reply_keeps_its_tag_and_status() {
        let r = Reply::Nonce { tag: 0x77, status: E_BAD_PROOF, nonce_s: [0u8; 16] };
        let mut buf = [0u8; DGRAM_MAX];
        let n = r.encode(&mut buf).expect("fits");
        let back = Reply::decode(&buf[..n]).expect("decodes");
        assert_eq!(back.tag(), 0x77);
        assert_eq!(back.status(), E_BAD_PROOF);
    }

    #[test]
    fn garbage_refuses_never_guessed() {
        let mut buf = [0u8; DGRAM_MAX];
        assert!(Reply::decode(&buf[..HEAD]).is_none());
        buf[..8].copy_from_slice(b"NOTMAGI\x00");
        assert!(Word::decode(&buf[..HEAD]).is_none());
        // A truncated AUTH (the shape guard).
        buf[..8].copy_from_slice(&MAGIC);
        buf[8] = OP_AUTH;
        assert!(Word::decode(&buf[..HEAD + 20]).is_none());
    }

    #[test]
    fn the_proof_message_is_pinned() {
        let mut out = [0u8; 32];
        proof_message(&[1u8; 16], 0x0700, 9, &mut out);
        assert_eq!(&out[..16], &[1u8; 16]);
        assert_eq!(out[16..24], 0x0700u64.to_le_bytes());
        assert_eq!(out[24..32], 9u64.to_le_bytes());
    }

    fn name(bytes: &[u8]) -> [u8; PRINCIPAL_MAX] {
        let mut n = [0u8; PRINCIPAL_MAX];
        n[..bytes.len()].copy_from_slice(bytes);
        n
    }
}
