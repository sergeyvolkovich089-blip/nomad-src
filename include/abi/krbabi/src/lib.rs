//! KRBAPI — the Kerberos wire, the subset RFC 4120 spellings the KDC
//! round speaks (AUTH-REMOTE-DESIGN.md §3, BRIEF-5 §3 "phase 2′").
//!
//! # What this crate is
//!
//! A **pure DER codec** for the messages the subset needs, with every
//! APPLICATION tag quoted verbatim from RFC 4120 §5.2/§7 — the wire is
//! the protocol, not the implementation. The crypto is srv-auth's
//! `crypto.rs` (RFC 8009, enctype 20, the `C‖H` cipher format this
//! crate's `EncryptedData.cipher` field carries as opaque bytes); the
//! transport is the NSOCK plane. The subset is pinned:
//!
//! * no cross-realm, no referral, no host addresses;
//! * preauth only `PA-ENC-TIMESTAMP` (the client's key, usage 1);
//! * `PrincipalName` is `NT-PRINCIPAL` with **one** component (the
//!   user names and the `host/mimoza` service word alike — both ends
//!   are this subset's own, so both agree; a real KDC's two-component
//!   service names are outside it);
//! * enctype 20 only, pvno 5 only.
//!
//! # The key-usage table (the design doc's §3 usage fix, accepted)
//!
//! | usage | what it keys |
//! |---|---|
//! | 1 | `PA-ENC-TIMESTAMP` under the client's key |
//! | 2 | the Ticket's `enc-part` under the service (host) key |
//! | 3 | the AS-REP's `enc-part` under the client's key |
//! | 6 | the authenticator's cksum in the TGS's AP-REQ (the TGS session key) |
//! | 7 | the authenticator itself in the TGS's AP-REQ (the TGS session key) |
//! | 8 | the TGS-REP's `enc-part` (the TGS session key) |
//! | 11 | the authenticator in an SSO AP-REQ (the service session key) |
//!
//! # DER here
//!
//! TLV, definite-length only, no bit-string padding (the one BIT
//! STRING the subset carries — `kdc-options` — is omitted: the default
//! empty options are the subset's own world). Encode into a
//! caller-owned buffer (a datagram is under 1472 bytes — the buffer
//! budget is the wire's own), decode from a slice, every refusal a
//! `None` (a lying datagram refuses, never overruns).
//!
//! ## Host tests
//!
//! Manual DER bytes (the tag/length discipline pinned from the
//! standard's own grammar) and round-trips through the codecs — the
//! frozen-ABI discipline every `include/abi/*` crate here follows.

#![no_std]

// ---------------------------------------------------------------------------
// The protocol's own constants (RFC 4120 §5.2, quoted)
// ---------------------------------------------------------------------------

/// The protocol version (`pvno` — RFC 4120 §5.4.1: Kerberos V5).
pub const PVNO: u64 = 5;

/// The one enctype this subset speaks (RFC 8009: `aes256-cts-hmac-sha384-192`).
pub const ENCTYPE: u64 = 20;

/// `AS-REQ` — [APPLICATION 10] (RFC 4120 §5.4.1, §7.5.1: "KDC-REQ").
pub const MSG_AS_REQ: u64 = 10;
/// `AS-REP` — [APPLICATION 11].
pub const MSG_AS_REP: u64 = 11;
/// `TGS-REQ` — [APPLICATION 12].
pub const MSG_TGS_REQ: u64 = 12;
/// `TGS-REP` — [APPLICATION 13].
pub const MSG_TGS_REP: u64 = 13;
/// `AP-REQ` — [APPLICATION 14].
pub const MSG_AP_REQ: u64 = 14;
/// `KRB-ERROR` — [APPLICATION 30].
pub const MSG_KRB_ERROR: u64 = 30;

/// `PA-TGS-REQ` — the AP-REQ preauth (RFC 4120 §5.2.7: padata-type 1).
pub const PA_TGS_REQ: u64 = 1;
/// `PA-ENC-TIMESTAMP` — the preauth the client's key answers (§7.5.1:
/// padata-type 2).
pub const PA_ENC_TIMESTAMP: u64 = 2;

/// `NT-PRINCIPAL` — the name type this subset speaks (§6.2: 1).
pub const NT_PRINCIPAL: u64 = 1;

/// The principal-name component's byte budget (the wire's own
/// datagram ceiling is the real bound; this is the fixed-slot budget).
pub const PRINCIPAL_MAX: usize = 64;

/// The realm's byte budget (the same fixed-slot rule).
pub const REALM_MAX: usize = 64;

// The local-identity AuthorizationData (the subset's own convention,
/// RFC 4120 §5.2.6's negative ad-type range — local use only).
pub const AD_TYPE_LOCAL: i64 = -0x4D5A;

/// The error codes this subset maps (RFC 4120 §7.5.9 — the client's
/// own table): the preauth proof refused (a wrong password).
pub const KDC_ERR_PREAUTH_FAILED: u64 = 24;
/// The principal is nobody's.
pub const KDC_ERR_C_PRINCIPAL_UNKNOWN: u64 = 6;

/// The whole KDC datagram's bound (the NSOCK plane's own ceiling —
/// one frame, all-or-nothing).
pub const DGRAM_MAX: usize = 1472;

// ---------------------------------------------------------------------------
// The calendar (Hinnant's civil algorithms — the epoch's own math)
// ---------------------------------------------------------------------------

/// Days from the civil date to 1970-01-01 (Howard Hinnant's
/// `days_from_civil` — the chrono-algorithms' own words, no library).
pub const fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = (m as i64 + 9) % 12; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d as i64 - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146097 + doe - 719468
}

/// The civil date from days since 1970-01-01 (the inverse — Hinnant's
/// `civil_from_days`).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------------------
// KerberosTime (GeneralizedTime, the subset's own spelling)
// ---------------------------------------------------------------------------

/// The GeneralizedTime word — `YYYYMMDDHHMMSSZ`, 15 bytes (RFC 4120
/// §5.2.3's own spelling; fractional seconds are outside the subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KrbTime {
    /// The 15 ASCII bytes, `YYYYMMDDHHMMSSZ`.
    pub text: [u8; 15],
}

impl KrbTime {
    /// The time from a civil date and the day's seconds.
    pub fn from_civil(y: u32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> Self {
        let mut text = [0u8; 15];
        let mut write = |at: usize, v: u32, width: usize| {
            let mut v = v;
            for i in (0..width).rev() {
                text[at + i] = b'0' + (v % 10) as u8;
                v /= 10;
            }
        };
        write(0, y % 10000, 4);
        write(4, m, 2);
        write(6, d, 2);
        write(8, hh, 2);
        write(10, mm, 2);
        write(12, ss, 2);
        text[14] = b'Z';
        Self { text }
    }

    /// The time from milliseconds since the Unix epoch (the clock
    /// word the transports carry — the calendar is Hinnant's).
    pub fn from_ms(ms: u64) -> Self {
        let days = (ms / 86_400_000) as i64;
        let rest = ms % 86_400_000;
        let (y, m, d) = civil_from_days(days);
        Self::from_civil(
            y.max(0) as u32,
            m,
            d,
            (rest / 3_600_000) as u32,
            ((rest % 3_600_000) / 60_000) as u32,
            ((rest % 60_000) / 1000) as u32,
        )
    }

    /// The seconds since the Unix epoch (the calendar's inverse —
    /// windows and expiries ride the difference, never the text).
    pub fn unix_secs(&self) -> u64 {
        let digits = |from: usize, width: usize| -> u64 {
            let mut v = 0u64;
            for i in 0..width {
                v = v * 10 + (self.text[from + i] - b'0') as u64;
            }
            v
        };
        let (y, m, d) = (
            digits(0, 4) as i64,
            digits(4, 2) as u32,
            digits(6, 2) as u32,
        );
        let days = days_from_civil(y, m, d);
        let secs = digits(8, 2) * 3600 + digits(10, 2) * 60 + digits(12, 2);
        (days.max(0) as u64) * 86400 + secs
    }
}

// ---------------------------------------------------------------------------
// The DER minimum (TLV, definite-length)
// ---------------------------------------------------------------------------

/// The universal tags this subset writes (X.660's own numbers).
pub mod tags {
    /// INTEGER.
    pub const INT: u8 = 0x02;
    /// OCTET STRING.
    pub const OCTETS: u8 = 0x04;
    /// GeneralizedTime.
    pub const GTIME: u8 = 0x18;
    /// SEQUENCE (constructed).
    pub const SEQ: u8 = 0x30;
}

/// An APPLICATION tag's byte: `[APPLICATION n]` constructed = `0x60 + n`
/// (the standard's own encoding — n < 31 needs no high-tag form).
pub const fn app(n: u8) -> u8 {
    0x60 + n
}

/// The encoded length's byte count (definite-length, short form up to
/// 127 — a datagram's own bound keeps the long form out of the wire).
const fn len_bytes(content_len: usize) -> usize {
    if content_len < 0x80 {
        1
    } else {
        1 + (content_len as u64).leading_zeros() as usize / 8 - 1
    }
}

/// Writes one TLV into `out` at `at`; the written span's end (or
/// `None` — no room).
fn put_tlv(out: &mut [u8], at: usize, tag: u8, content: &[u8]) -> Option<usize> {
    let l = content.len();
    let end = at.checked_add(1)?.checked_add(len_bytes(l))?.checked_add(l)?;
    if end > out.len() {
        return None;
    }
    out[at] = tag;
    if l < 0x80 {
        out[at + 1] = l as u8;
    } else {
        // The long form: the count of length bytes, then the length.
        let n = len_bytes(l) - 1;
        out[at + 1] = 0x80 | n as u8;
        for i in 0..n {
            out[at + 2 + i] = (l >> (8 * (n - 1 - i))) as u8;
        }
    }
    out[at + 1 + len_bytes(l)..end].copy_from_slice(content);
    Some(end)
}

/// A DER writer over a caller-owned buffer — every method appends one
/// TLV and advances (`None` — the buffer is out).
pub struct Der<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl<'a> Der<'a> {
    /// A writer at the buffer's head.
    pub fn new(out: &'a mut [u8]) -> Self {
        Self { out, at: 0 }
    }

    /// The written span's length.
    pub fn len(&self) -> usize {
        self.at
    }

    /// One raw TLV (the composition's own brick).
    pub fn tlv(&mut self, tag: u8, content: &[u8]) -> Option<()> {
        self.at = put_tlv(self.out, self.at, tag, content)?;
        Some(())
    }

    /// One INTEGER (`u64` — the non-negative words; the one negative
    /// integer this subset writes is [`AD_TYPE_LOCAL`], under
    /// [`Der::int_i64`]).
    pub fn int(&mut self, v: u64) -> Option<()> {
        self.int_i64(v as i64)
    }

    /// One INTEGER, signed (the DER minimal-bytes rule: the leading
    /// bytes a positive value's own high bit does not demand — and a
    /// negative value's own high bit does — strip off).
    pub fn int_i64(&mut self, v: i64) -> Option<()> {
        let be = v.to_be_bytes();
        // The first significant byte: for a positive value, the first
        // non-zero byte (or a byte the next one's high bit forces);
        // for a negative, the first that is not a pure sign extension.
        let mut start = 0usize;
        if v >= 0 {
            while start < 7 && be[start] == 0 && be[start + 1] & 0x80 == 0 {
                start += 1;
            }
        } else {
            while start < 7 && be[start] == 0xFF && be[start + 1] & 0x80 != 0 {
                start += 1;
            }
        }
        let _n = 8 - start;
        self.tlv(tags::INT, &be[start..])
    }

    /// One OCTET STRING.
    pub fn octets(&mut self, bytes: &[u8]) -> Option<()> {
        self.tlv(tags::OCTETS, bytes)
    }

    /// One KerberosTime (GeneralizedTime — the 15 ASCII bytes verbatim).
    pub fn time(&mut self, t: &KrbTime) -> Option<()> {
        self.tlv(tags::GTIME, &t.text)
    }

    /// One SEQUENCE over pre-encoded content.
    pub fn seq(&mut self, content: &[u8]) -> Option<()> {
        self.tlv(tags::SEQ, content)
    }

    /// One APPLICATION-class constructed element (the message wrappers
    /// and the Ticket/EncTicketPart/Authenticator/Enc*RepPart tags).
    pub fn app(&mut self, n: u8, content: &[u8]) -> Option<()> {
        self.tlv(app(n), content)
    }
}

/// A DER reader over a datagram's bytes — every method takes the next
/// TLV (a lying length refuses with `None`, never overruns).
pub struct DerReader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> DerReader<'a> {
    /// A reader at the datagram's head.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// Whether the whole datagram was consumed (the strict codec's own
    /// word — trailing bytes are a lying shape).
    pub fn is_empty(&self) -> bool {
        self.at == self.bytes.len()
    }

    /// Takes the next TLV (the tag must match); the content's slice.
    fn next(&mut self, want: u8) -> Option<&'a [u8]> {
        let tag = *self.bytes.get(self.at)?;
        if tag != want {
            return None;
        }
        let mut at = self.at + 1;
        let first = *self.bytes.get(at)?;
        at += 1;
        let len = if first < 0x80 {
            first as usize
        } else {
            let n = (first & 0x7F) as usize;
            if n == 0 || n > 8 {
                return None; // the long form's own bound
            }
            let mut len = 0usize;
            for _ in 0..n {
                len = (len << 8) | *self.bytes.get(at)? as usize;
                at += 1;
            }
            len
        };
        let end = at.checked_add(len)?;
        let content = self.bytes.get(at..end)?;
        self.at = end;
        Some(content)
    }

    /// Takes one INTEGER (`u64` — the subset's non-negative words).
    pub fn int(&mut self) -> Option<u64> {
        let content = self.next(tags::INT)?;
        if content.is_empty() || content.len() > 8 {
            return None;
        }
        let mut v = if content[0] & 0x80 != 0 {
            u64::MAX // sign-extend the leading byte
        } else {
            0
        };
        for b in content {
            v = (v << 8) | *b as u64;
        }
        Some(v)
    }

    /// Takes one INTEGER as signed (the local ad-type's own word).
    pub fn int_i64(&mut self) -> Option<i64> {
        let content = self.next(tags::INT)?;
        if content.is_empty() || content.len() > 8 {
            return None;
        }
        let mut v = if content[0] & 0x80 != 0 {
            i64::MAX // sign-extend: -1's own arithmetic
        } else {
            0
        };
        for b in content {
            v = (v << 8) | *b as i64;
        }
        Some(v)
    }

    /// Takes one OCTET STRING.
    pub fn octets(&mut self) -> Option<&'a [u8]> {
        self.next(tags::OCTETS)
    }

    /// Takes one GeneralizedTime (the 15 bytes' own shape).
    pub fn time(&mut self) -> Option<KrbTime> {
        let content = self.next(tags::GTIME)?;
        if content.len() != 15 || content[14] != b'Z' {
            return None;
        }
        if !content[..14].iter().all(u8::is_ascii_digit) {
            return None;
        }
        let mut text = [0u8; 15];
        text.copy_from_slice(content);
        Some(KrbTime { text })
    }

    /// Enters one SEQUENCE (the content's own reader).
    pub fn seq(&mut self) -> Option<DerReader<'a>> {
        let content = self.next(tags::SEQ)?;
        Some(DerReader::new(content))
    }

    /// Enters one APPLICATION element `n` (the tag's own byte).
    pub fn application(&mut self, n: u8) -> Option<DerReader<'a>> {
        let content = self.next(app(n))?;
        Some(DerReader::new(content))
    }

    /// The next tag without taking it (the padata pair's own
    /// discrimination).
    pub fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }
}

// ---------------------------------------------------------------------------
// The wire shapes (the subset's own structs — fixed slots, no borrow)
// ---------------------------------------------------------------------------

/// The GeneralString tag (X.680's own number — the Realm and the
/// principal components ride it).
pub const TAG_GSTRING: u8 = 0x1B;

/// The one GeneralString's byte budget (Realm and principal component
/// share it — the wire's fixed-slot rule).
pub const STRING_MAX: usize = 64;

/// The cipher's byte budget (an `EncryptedData.cipher` — the `C‖H`
/// word of an encrypted EncTicketPart/Authenticator/RepPart; the
/// subset's own shapes stay far below it).
pub const CIPHER_MAX: usize = 512;

/// The padata value's byte budget (a raw preauth ciphertext or the
/// DER of a nested AP-REQ).
pub const PADATA_MAX: usize = 512;

/// The local identity's DER bytes (SEQUENCE of three INTEGERs —
/// uid/gid/rights; the subset's own convention, both ends this crate).
pub const AD_DATA_MAX: usize = 32;

/// One principal name: NT-PRINCIPAL, one component (the subset's pin).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalName {
    /// The one component's bytes (`sergey`, `host/mimoza` — the
    /// service word rides one component under this subset).
    pub name: [u8; STRING_MAX],
    pub len: usize,
}

impl PrincipalName {
    /// A name from bytes (1..=[`STRING_MAX`], else `None`).
    pub fn new(name: &[u8]) -> Option<Self> {
        if name.is_empty() || name.len() > STRING_MAX {
            return None;
        }
        let mut buf = [0u8; STRING_MAX];
        buf[..name.len()].copy_from_slice(name);
        Some(Self { name: buf, len: name.len() })
    }

    /// The name's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.name[..self.len]
    }

    /// `SEQUENCE { INTEGER name-type, SEQUENCE { GeneralString } }`
    /// into the writer.
    fn encode(&self, der: &mut Der<'_>) -> Option<()> {
        let mut content = [0u8; STRING_MAX + 8];
        let mut inner = Der::new(&mut content);
        inner.int(NT_PRINCIPAL)?;
        // name-string: SEQUENCE OF GeneralString — one component.
        let mut name_seq = [0u8; STRING_MAX + 4];
        let mut n = Der::new(&mut name_seq);
        n.tlv(TAG_GSTRING, self.as_bytes())?;
        let __l = n.len();
        inner.seq(&name_seq[..__l])?;
        let __l = inner.len();
        der.seq(&content[..__l])
    }

    /// The `SEQUENCE`'s content reader (the decode's own half).
    fn decode(r: &mut DerReader<'_>) -> Option<Self> {
        let mut seq = r.seq()?;
        let nt = seq.int()?;
        if nt != NT_PRINCIPAL {
            return None; // the subset speaks one name-type
        }
        let mut strings = seq.seq()?; // name-string
        let component = strings.next(TAG_GSTRING)?;
        let name = Self::new(component)?;
        if !strings.is_empty() {
            return None; // one component — the subset's own pin
        }
        if !seq.is_empty() {
            return None; // nothing trails the pair
        }
        Some(name)
    }
}

/// One realm (a GeneralString — the fixed-slot copy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Realm {
    pub bytes: [u8; STRING_MAX],
    pub len: usize,
}

impl Realm {
    /// A realm from bytes (1..=[`STRING_MAX`], else `None`).
    pub fn new(realm: &[u8]) -> Option<Self> {
        if realm.is_empty() || realm.len() > STRING_MAX {
            return None;
        }
        let mut buf = [0u8; STRING_MAX];
        buf[..realm.len()].copy_from_slice(realm);
        Some(Self { bytes: buf, len: realm.len() })
    }

    /// The realm's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// One EncryptionKey: `SEQUENCE { INTEGER keytype, OCTET STRING key }`
/// (the subset's one keytype is 20; the bytes are the 32-byte word).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptionKey {
    pub keytype: u64,
    pub key: [u8; 32],
    pub key_len: usize,
}

impl EncryptionKey {
    /// An enctype-20 key of exactly 32 bytes (else `None` — the
    /// subset's own shape).
    pub fn new(key: &[u8]) -> Option<Self> {
        if key.len() != 32 {
            return None;
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(key);
        Some(Self { keytype: ENCTYPE, key: buf, key_len: 32 })
    }

    fn encode(&self, der: &mut Der<'_>) -> Option<()> {
        let mut content = [0u8; 48];
        let mut inner = Der::new(&mut content);
        inner.int(self.keytype)?;
        inner.octets(&self.key[..self.key_len])?;
        let __l = inner.len();
        der.seq(&content[..__l])
    }

    fn decode(r: &mut DerReader<'_>) -> Option<Self> {
        let mut seq = r.seq()?;
        let keytype = seq.int()?;
        let key = seq.octets()?;
        if !seq.is_empty() {
            return None;
        }
        if keytype != ENCTYPE || key.len() != 32 {
            return None; // the subset's one shape
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(key);
        Some(Self { keytype, key: buf, key_len: key.len() })
    }
}

/// One EncryptedData: `SEQUENCE { INTEGER etype, OCTET STRING cipher }`
/// (kvno is outside the subset). The cipher carries the crypto.rs
/// `C‖H` word as opaque bytes — this crate never decrypts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedData {
    pub etype: u64,
    pub cipher: [u8; CIPHER_MAX],
    pub cipher_len: usize,
}

impl EncryptedData {
    /// The encrypted blob's bytes.
    pub fn cipher_bytes(&self) -> &[u8] {
        &self.cipher[..self.cipher_len]
    }

    /// An enctype-20 blob (the only shape the subset speaks).
    pub fn new(cipher: &[u8]) -> Option<Self> {
        if cipher.len() > CIPHER_MAX {
            return None;
        }
        let mut buf = [0u8; CIPHER_MAX];
        buf[..cipher.len()].copy_from_slice(cipher);
        Some(Self { etype: ENCTYPE, cipher: buf, cipher_len: cipher.len() })
    }

    fn encode(&self, der: &mut Der<'_>) -> Option<()> {
        let mut content = [0u8; CIPHER_MAX + 16];
        let mut inner = Der::new(&mut content);
        inner.int(self.etype)?;
        inner.octets(self.cipher_bytes())?;
        let __l = inner.len();
        der.seq(&content[..__l])
    }

    fn decode(r: &mut DerReader<'_>) -> Option<Self> {
        let mut seq = r.seq()?;
        let etype = seq.int()?;
        let cipher = seq.octets()?;
        if !seq.is_empty() {
            return None;
        }
        if etype != ENCTYPE || cipher.len() > CIPHER_MAX {
            return None;
        }
        let mut buf = [0u8; CIPHER_MAX];
        buf[..cipher.len()].copy_from_slice(cipher);
        Some(Self { etype, cipher: buf, cipher_len: cipher.len() })
    }
}

/// One PA-Data: `SEQUENCE { INTEGER padata-type, OCTET STRING value }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaData {
    pub pa_type: u64,
    /// The value's bytes — the preauth's own payload (the raw
    /// ciphertext for `PA-ENC-TIMESTAMP`, the DER of an AP-REQ for
    /// `PA-TGS-REQ`).
    pub value: [u8; PADATA_MAX],
    pub value_len: usize,
}

impl PaData {
    /// The value's bytes.
    pub fn value_bytes(&self) -> &[u8] {
        &self.value[..self.value_len]
    }

    /// A PA-Data of the given type and payload.
    pub fn new(pa_type: u64, value: &[u8]) -> Option<Self> {
        if value.len() > PADATA_MAX {
            return None;
        }
        let mut buf = [0u8; PADATA_MAX];
        buf[..value.len()].copy_from_slice(value);
        Some(Self { pa_type, value: buf, value_len: value.len() })
    }

    fn encode(&self, der: &mut Der<'_>) -> Option<()> {
        let mut content = [0u8; PADATA_MAX + 16];
        let mut inner = Der::new(&mut content);
        inner.int(self.pa_type)?;
        inner.octets(self.value_bytes())?;
        let __l = inner.len();
        der.seq(&content[..__l])
    }

    fn decode(r: &mut DerReader<'_>) -> Option<Self> {
        let mut seq = r.seq()?;
        let pa_type = seq.int()?;
        let value = seq.octets()?;
        if !seq.is_empty() {
            return None;
        }
        if value.len() > PADATA_MAX {
            return None;
        }
        let mut buf = [0u8; PADATA_MAX];
        buf[..value.len()].copy_from_slice(value);
        Some(Self { pa_type, value: buf, value_len: value.len() })
    }
}

/// The local identity — the subset's own AuthorizationData payload:
/// `ad-type = -0x4D5A` (negative = local use, RFC 4120 §5.2.6's own
/// range; `0x4D5A` spells "MZ"), `ad-data = DER(uid, gid, rights)`
/// (a plain SEQUENCE of three INTEGERs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalIdentity {
    pub uid: u32,
    pub gid: u32,
    pub rights: u32,
}

impl LocalIdentity {
    /// The ad-data DER — the bytes and their length (the SEQUENCE of
    /// the three INTEGERs).
    pub fn encode(&self) -> Option<([u8; AD_DATA_MAX], usize)> {
        let mut out = [0u8; AD_DATA_MAX];
        let n = {
            let mut der = Der::new(&mut out);
            let mut content = [0u8; 24];
            let mut inner = Der::new(&mut content);
            inner.int(self.uid as u64)?;
            inner.int(self.gid as u64)?;
            inner.int(self.rights as u64)?;
            let __l = inner.len();
            der.seq(&content[..__l])?;
            der.len()
        };
        Some((out, n))
    }

    /// The ad-data DER decode (the strict shape — three INTEGERs,
    /// nothing else).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = DerReader::new(bytes);
        let mut seq = r.seq()?;
        let uid = seq.int()?;
        let gid = seq.int()?;
        let rights = seq.int()?;
        if !seq.is_empty() || !r.is_empty() {
            return None;
        }
        Some(Self { uid: uid as u32, gid: gid as u32, rights: rights as u32 })
    }
}

/// The checksum the TGS's authenticator carries over the req-body
/// (`Checksum ::= SEQUENCE { INTEGER cksumtype, OCTET STRING checksum }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checksum {
    pub cksumtype: u64,
    pub checksum: [u8; 24],
}

impl Checksum {
    /// The HMAC-SHA-384-192 shape (RFC 8009's own cksum — 24 bytes).
    pub const CKSUMTYPE: u64 = 14; // hmac-sha384-192-aes256 (RFC 8009 §6)

    /// A checksum from exactly 24 bytes (the truncated tag's own
    /// shape; anything else is not this profile's word).
    pub fn new_hmac(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 24 {
            return None;
        }
        let mut buf = [0u8; 24];
        buf.copy_from_slice(bytes);
        Some(Self { cksumtype: Self::CKSUMTYPE, checksum: buf })
    }

    fn encode(&self, der: &mut Der<'_>) -> Option<()> {
        let mut content = [0u8; 40];
        let mut inner = Der::new(&mut content);
        inner.int(self.cksumtype)?;
        inner.octets(&self.checksum)?;
        let __l = inner.len();
        der.seq(&content[..__l])
    }

    fn decode(r: &mut DerReader<'_>) -> Option<Self> {
        let mut seq = r.seq()?;
        let cksumtype = seq.int()?;
        let checksum = seq.octets()?;
        if !seq.is_empty() {
            return None;
        }
        if checksum.len() != 24 {
            return None;
        }
        let mut buf = [0u8; 24];
        buf.copy_from_slice(checksum);
        Some(Self { cksumtype, checksum: buf })
    }
}

/// One Ticket: `[APPLICATION 1] SEQUENCE { INTEGER tkt-vno, Realm,
/// PrincipalName sname, EncryptedData enc-part }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub tkt_vno: u64,
    pub realm: Realm,
    pub sname: PrincipalName,
    pub enc_part: EncryptedData,
}

impl Ticket {
    /// The DER bytes into the caller's buffer.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        self.encode_into(&mut der)?;
        Some(der.len())
    }

    /// The DER decode from the datagram bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = DerReader::new(bytes);
        let t = Self::decode_from(&mut r)?;
        if !r.is_empty() {
            return None;
        }
        Some(t)
    }

    fn encode_into(&self, der: &mut Der<'_>) -> Option<()> {
        let mut content = [0u8; CIPHER_MAX + STRING_MAX * 2 + 64];
        let mut inner = Der::new(&mut content);
        inner.int(self.tkt_vno)?;
        inner.tlv(TAG_GSTRING, self.realm.as_bytes())?;
        self.sname.encode(&mut inner)?;
        self.enc_part.encode(&mut inner)?;
        let __l = inner.len();
        der.app(1, &content[..__l])
    }

    fn decode_from(r: &mut DerReader<'_>) -> Option<Self> {
        let mut app = r.application(1)?;
        let tkt_vno = app.int()?;
        if tkt_vno != PVNO {
            return None;
        }
        let realm_bytes = app.next(TAG_GSTRING)?;
        let realm = Realm::new(realm_bytes)?;
        let sname = PrincipalName::decode(&mut app)?;
        let enc_part = EncryptedData::decode(&mut app)?;
        if !app.is_empty() {
            return None;
        }
        Some(Self { tkt_vno, realm, sname, enc_part })
    }
}

/// The EncTicketPart (the ticket's plaintext): `[APPLICATION 3]
/// SEQUENCE { EncryptionKey key, Realm crealm, PrincipalName cname,
/// KerberosTime authtime, KerberosTime endtime,
/// SEQUENCE OF AuthorizationData OPTIONAL }` — the authorization-data
/// rides only the local-identity shape (the subset's own pin).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncTicketPart {
    pub key: EncryptionKey,
    pub crealm: Realm,
    pub cname: PrincipalName,
    pub authtime: KrbTime,
    pub endtime: KrbTime,
    /// The KDC's local-identity word (absent = the subset's refusal
    /// at the reader's side; the reference KDC always writes one).
    pub authorization_data: Option<LocalIdentity>,
}

impl EncTicketPart {
    /// The DER bytes into the caller's buffer (the ticket's plaintext —
    /// the caller encrypts them under the usage the exchange spells).
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        self.encode_into(&mut der)?;
        Some(der.len())
    }

    /// The DER decode from the plaintext bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = DerReader::new(bytes);
        let part = Self::decode_from(&mut r)?;
        if !r.is_empty() {
            return None;
        }
        Some(part)
    }

    fn encode_into(&self, der: &mut Der<'_>) -> Option<()> {
        let mut content = [0u8; 256];
        let mut inner = Der::new(&mut content);
        self.key.encode(&mut inner)?;
        inner.tlv(TAG_GSTRING, self.crealm.as_bytes())?;
        self.cname.encode(&mut inner)?;
        inner.time(&self.authtime)?;
        inner.time(&self.endtime)?;
        if let Some(id) = self.authorization_data {
            // authorization-data: SEQUENCE OF AuthorizationData — one
            // element: SEQUENCE { INTEGER ad-type, OCTET STRING ad-data }.
            let (id_bytes, id_len) = id.encode()?;
            let mut element = [0u8; AD_DATA_MAX + 16];
            let mut el = Der::new(&mut element);
            el.int_i64(AD_TYPE_LOCAL)?;
            el.octets(&id_bytes[..id_len])?;
            let mut ads = [0u8; AD_DATA_MAX + 24];
            let mut seq_of = Der::new(&mut ads);
            let __l = el.len();
            seq_of.seq(&element[..__l])?;
            let __l = seq_of.len();
            inner.seq(&ads[..__l])?;
        }
        let __l = inner.len();
        der.app(3, &content[..__l])
    }

    fn decode_from(r: &mut DerReader<'_>) -> Option<Self> {
        let mut app = r.application(3)?;
        let key = EncryptionKey::decode(&mut app)?;
        let crealm_bytes = app.next(TAG_GSTRING)?;
        let crealm = Realm::new(crealm_bytes)?;
        let cname = PrincipalName::decode(&mut app)?;
        let authtime = app.time()?;
        let endtime = app.time()?;
        let authorization_data = if app.peek() == Some(tags::SEQ) {
            // SEQUENCE OF AuthorizationData — exactly one element, the
            // local-identity shape.
            let mut seq_of = app.seq()?;
            let mut element = seq_of.seq()?;
            let ad_type = element.int_i64()?;
            if ad_type != AD_TYPE_LOCAL {
                return None;
            }
            let ad_data = element.octets()?;
            if !element.is_empty() || !seq_of.is_empty() {
                return None;
            }
            Some(LocalIdentity::decode(ad_data)?)
        } else {
            None
        };
        if !app.is_empty() {
            return None;
        }
        Some(Self { key, crealm, cname, authtime, endtime, authorization_data })
    }
}

// ---------------------------------------------------------------------------
// The messages (the KDC exchanges and the AP-REQ)
// ---------------------------------------------------------------------------

/// The KDC-REQ-BODY subset: a plain `SEQUENCE` of the words the walk
/// needs (the context-tag spellings of §5.4.1 are outside — the
/// subset's own members ride universal tags, both ends this crate):
/// `cname` (optional — the AS walk), `realm`, `sname` (optional), the
/// `till` ceiling, `nonce`, the one `etype`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdcReqBody {
    pub cname: Option<PrincipalName>,
    pub realm: Realm,
    pub sname: Option<PrincipalName>,
    pub till: Option<KrbTime>,
    pub nonce: u64,
    pub etype: u64,
}

impl KdcReqBody {
    /// The body's own DER bytes (the authenticator's checksum
    /// substrate — the same bytes the request carries: the universal
    /// tags keep the standalone encoding identical to the one inside
    /// the wrapper, so both ends sum the same stream).
    pub fn encode_bytes(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        self.encode(&mut der)?;
        Some(der.len())
    }

    fn encode(&self, der: &mut Der<'_>) -> Option<()> {
        let mut content = [0u8; STRING_MAX * 2 + 64];
        let mut inner = Der::new(&mut content);
        if let Some(cname) = &self.cname {
            cname.encode(&mut inner)?;
        }
        inner.tlv(TAG_GSTRING, self.realm.as_bytes())?;
        if let Some(sname) = &self.sname {
            sname.encode(&mut inner)?;
        }
        if let Some(till) = &self.till {
            inner.time(till)?;
        }
        inner.int(self.nonce)?;
        // etype: SEQUENCE OF INTEGER — the subset's one enctype.
        let mut etypes = [0u8; 8];
        let mut e = Der::new(&mut etypes);
        e.int(self.etype)?;
        let __l = e.len();
        inner.seq(&etypes[..__l])?;
        let __l = inner.len();
        der.seq(&content[..__l])
    }

    fn decode(r: &mut DerReader<'_>) -> Option<Self> {
        let mut seq = r.seq()?;
        // The optional members: the next tag discriminates.
        let cname = if seq.peek() == Some(tags::SEQ) { Some(PrincipalName::decode(&mut seq)?) } else { None };
        let realm = Realm::new(seq.next(TAG_GSTRING)?)?;
        let sname = if seq.peek() == Some(tags::SEQ) { Some(PrincipalName::decode(&mut seq)?) } else { None };
        let till = if seq.peek() == Some(tags::GTIME) { Some(seq.time()?) } else { None };
        let nonce = seq.int()?;
        let mut etypes = seq.seq()?; // SEQUENCE OF INTEGER
        let etype = etypes.int()?;
        if !etypes.is_empty() {
            return None; // one enctype — the subset's own pin
        }
        if !seq.is_empty() {
            return None;
        }
        Some(Self { cname, realm, sname, till, nonce, etype })
    }
}

/// One KDC-REQ (the AS-REQ [10] and TGS-REQ [12] shapes — the wrapper
/// discriminates): `pvno, msg-type, padata (one PA-Data), req-body`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdcReq {
    pub msg_type: u64,
    pub padata: Option<PaData>,
    pub body: KdcReqBody,
}

impl KdcReq {
    /// An AS-REQ (the message-type word rides the wrapper).
    pub const fn as_req(body: KdcReqBody, padata: Option<PaData>) -> Self {
        Self { msg_type: MSG_AS_REQ, padata, body }
    }

    /// A TGS-REQ.
    pub const fn tgs_req(body: KdcReqBody, padata: Option<PaData>) -> Self {
        Self { msg_type: MSG_TGS_REQ, padata, body }
    }

    /// The message into the caller's datagram buffer; the written
    /// length (the datagram's own ceiling is the budget).
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        let mut content = [0u8; DGRAM_MAX];
        let mut inner = Der::new(&mut content);
        inner.int(PVNO)?;
        inner.int(self.msg_type)?;
        if let Some(pa) = &self.padata {
            // padata: SEQUENCE OF PA-Data — the subset's one element.
            let mut pas = [0u8; PADATA_MAX + 16];
            let mut p = Der::new(&mut pas);
            pa.encode(&mut p)?;
            let __l = p.len();
            inner.seq(&pas[..__l])?;
        }
        self.body.encode(&mut inner)?;
        let __l = inner.len();
        der.app(self.msg_type as u8, &content[..__l])?;
        Some(der.len())
    }

    /// The datagram's decode — the wrapper's own APPLICATION tag
    /// (`AS-REQ [10]` or `TGS-REQ [12]`), the strict shapes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = DerReader::new(bytes);
        // The wrapper's own discrimination: a failed `application(10)`
        // leaves the reader un-advanced (the tag read never commits),
        // so the same reader re-tries [12] — and the final
        // `r.is_empty()` check stays honest either way.
        let mut app = r.application(10).or_else(|| r.application(12))?;
        let pvno = app.int()?;
        if pvno != PVNO {
            return None;
        }
        let msg_type = app.int()?;
        if msg_type != MSG_AS_REQ && msg_type != MSG_TGS_REQ {
            return None;
        }
        let padata = if app.peek() == Some(tags::SEQ) {
            let mut pas = app.seq()?; // SEQUENCE OF PA-Data
            let pa = PaData::decode(&mut pas)?;
            if !pas.is_empty() {
                return None; // one element — the subset's own pin
            }
            Some(pa)
        } else {
            None
        };
        let body = KdcReqBody::decode(&mut app)?;
        if !app.is_empty() || !r.is_empty() {
            return None;
        }
        Some(Self { msg_type, padata, body })
    }
}

/// The KDC-REP subset (the AS-REP [11] and TGS-REP [13] shapes):
/// `pvno, msg-type, crealm, cname, ticket, enc-part`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdcRep {
    pub msg_type: u64,
    pub crealm: Realm,
    pub cname: PrincipalName,
    pub ticket: Ticket,
    pub enc_part: EncryptedData,
}

impl KdcRep {
    /// The message into the caller's datagram buffer.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        let mut content = [0u8; DGRAM_MAX];
        let mut inner = Der::new(&mut content);
        inner.int(PVNO)?;
        inner.int(self.msg_type)?;
        inner.tlv(TAG_GSTRING, self.crealm.as_bytes())?;
        self.cname.encode(&mut inner)?;
        self.ticket.encode_into(&mut inner)?;
        self.enc_part.encode(&mut inner)?;
        let __l = inner.len();
        der.app(self.msg_type as u8, &content[..__l])?;
        Some(der.len())
    }

    /// The datagram's decode — [11] or [13] wrappers, the strict
    /// shapes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let msg_type = if DerReader::new(bytes).peek() == Some(app(11)) {
            MSG_AS_REP
        } else if DerReader::new(bytes).peek() == Some(app(13)) {
            MSG_TGS_REP
        } else {
            return None;
        };
        let mut r = DerReader::new(bytes);
        let mut app = r.application(msg_type as u8)?;
        let pvno = app.int()?;
        if pvno != PVNO {
            return None;
        }
        let seen_type = app.int()?;
        if seen_type != msg_type {
            return None;
        }
        let crealm = Realm::new(app.next(TAG_GSTRING)?)?;
        let cname = PrincipalName::decode(&mut app)?;
        let ticket = Ticket::decode_from(&mut app)?;
        let enc_part = EncryptedData::decode(&mut app)?;
        if !app.is_empty() || !r.is_empty() {
            return None;
        }
        Some(Self { msg_type, crealm, cname, ticket, enc_part })
    }
}

/// The AP-REQ (the SSO word): `[APPLICATION 14] SEQUENCE { pvno,
/// msg-type (14), ap-options (an empty BIT STRING — the subset's
/// default), Ticket, Authenticator (EncryptedData) }`. The
/// authenticator's cipher is the encrypted DER of [`Authenticator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApReq {
    pub ticket: Ticket,
    pub authenticator: EncryptedData,
}

impl ApReq {
    /// The message into the caller's datagram buffer.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        let mut content = [0u8; DGRAM_MAX];
        let mut inner = Der::new(&mut content);
        inner.int(PVNO)?;
        inner.int(MSG_AP_REQ)?;
        // ap-options: BIT STRING, no bits (the subset's default — the
        // standard's own empty word: a length byte of zero unused bits).
        inner.tlv(0x03, &[0x00])?;
        self.ticket.encode_into(&mut inner)?;
        self.authenticator.encode(&mut inner)?;
        let __l = inner.len();
        der.app(14, &content[..__l])?;
        Some(der.len())
    }

    /// The datagram's decode — the wrapper `0x6E`, pvno 5, msg-type
    /// 14 (the full parse the SSO word demands: anything else is not
    /// an AP-REQ, the caller treats it as a password).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = DerReader::new(bytes);
        if r.peek() != Some(app(14)) {
            return None;
        }
        let mut app = r.application(14)?;
        let pvno = app.int()?;
        if pvno != PVNO {
            return None;
        }
        let msg_type = app.int()?;
        if msg_type != MSG_AP_REQ {
            return None;
        }
        // ap-options: the empty BIT STRING.
        let opts = app.next(0x03)?;
        if opts.len() != 1 || opts[0] != 0 {
            return None;
        }
        let ticket = Ticket::decode_from(&mut app)?;
        let authenticator = EncryptedData::decode(&mut app)?;
        if !app.is_empty() || !r.is_empty() {
            return None;
        }
        Some(Self { ticket, authenticator })
    }
}

/// The Authenticator subset: `[APPLICATION 2] SEQUENCE {
/// authenticator-vno, crealm, cname, cksum (optional), cusec, ctime }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authenticator {
    pub crealm: Realm,
    pub cname: PrincipalName,
    pub cksum: Option<Checksum>,
    pub cusec: u64,
    pub ctime: KrbTime,
}

impl Authenticator {
    /// The DER bytes into the caller's buffer (the wire's own
    /// plaintext — the caller encrypts them under the usage the
    /// exchange spells).
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        let mut content = [0u8; STRING_MAX * 2 + 96];
        let mut inner = Der::new(&mut content);
        inner.int(PVNO)?; // authenticator-vno — the RFC's own 5
        inner.tlv(TAG_GSTRING, self.crealm.as_bytes())?;
        self.cname.encode(&mut inner)?;
        if let Some(ck) = &self.cksum {
            ck.encode(&mut inner)?;
        }
        inner.int(self.cusec)?;
        inner.time(&self.ctime)?;
        let __l = inner.len();
        der.app(2, &content[..__l])?;
        Some(der.len())
    }

    /// The DER decode (the strict shape).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = DerReader::new(bytes);
        let mut app = r.application(2)?;
        let vno = app.int()?;
        if vno != PVNO {
            return None;
        }
        let crealm = Realm::new(app.next(TAG_GSTRING)?)?;
        let cname = PrincipalName::decode(&mut app)?;
        // The optional cksum: the next tag discriminates (SEQUENCE =
        // Checksum; INTEGER = cusec).
        let cksum = if app.peek() == Some(tags::SEQ) { Some(Checksum::decode(&mut app)?) } else { None };
        let cusec = app.int()?;
        let ctime = app.time()?;
        if !app.is_empty() || !r.is_empty() {
            return None;
        }
        Some(Self { crealm, cname, cksum, cusec, ctime })
    }
}

/// The EncASRepPart [25] / EncTGSRepPart [26] subset — one shape (the
/// KDC-REP's encrypted part's plaintext): `key, nonce, authtime,
/// endtime, srealm, sname`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdcRepPart {
    pub msg_type: u64, // 25 (AS) or 26 (TGS) — the wrapper's own word
    pub key: EncryptionKey,
    pub nonce: u64,
    pub authtime: KrbTime,
    pub endtime: KrbTime,
    pub srealm: Realm,
    pub sname: PrincipalName,
}

impl KdcRepPart {
    /// The DER bytes into the caller's buffer.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        let mut content = [0u8; STRING_MAX * 2 + 96];
        let mut inner = Der::new(&mut content);
        self.key.encode(&mut inner)?;
        inner.int(self.nonce)?;
        inner.time(&self.authtime)?;
        inner.time(&self.endtime)?;
        inner.tlv(TAG_GSTRING, self.srealm.as_bytes())?;
        self.sname.encode(&mut inner)?;
        let __l = inner.len();
        der.app(self.msg_type as u8, &content[..__l])?;
        Some(der.len())
    }

    /// The DER decode — [25] or [26] wrappers.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let msg_type = if DerReader::new(bytes).peek() == Some(app(25)) {
            25
        } else if DerReader::new(bytes).peek() == Some(app(26)) {
            26
        } else {
            return None;
        };
        let mut r = DerReader::new(bytes);
        let mut app = r.application(msg_type as u8)?;
        let key = EncryptionKey::decode(&mut app)?;
        let nonce = app.int()?;
        let authtime = app.time()?;
        let endtime = app.time()?;
        let srealm = Realm::new(app.next(TAG_GSTRING)?)?;
        let sname = PrincipalName::decode(&mut app)?;
        if !app.is_empty() || !r.is_empty() {
            return None;
        }
        Some(Self { msg_type, key, nonce, authtime, endtime, srealm, sname })
    }
}

/// The PA-ENC-TS-ENC (the preauth's plaintext): `SEQUENCE {
/// timestamp KerberosTime, usec INTEGER }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaEncTs {
    pub timestamp: KrbTime,
    pub usec: u64,
}

impl PaEncTs {
    /// The DER bytes into the caller's buffer (the wire's own
    /// plaintext — the caller encrypts under usage 1).
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        let mut content = [0u8; 32];
        let mut inner = Der::new(&mut content);
        inner.time(&self.timestamp)?;
        inner.int(self.usec)?;
        let __l = inner.len();
        der.seq(&content[..__l])?;
        Some(der.len())
    }

    /// The DER decode.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = DerReader::new(bytes);
        let mut seq = r.seq()?;
        let timestamp = seq.time()?;
        let usec = seq.int()?;
        if !seq.is_empty() || !r.is_empty() {
            return None;
        }
        Some(Self { timestamp, usec })
    }
}

/// The KRB-ERROR subset: `[APPLICATION 30] SEQUENCE { pvno, msg-type
/// (30), ctime, stime, susec, error-code }`. The RFC's own ctime/cusec
/// are optional under *context* tags; this subset rides universal tags
/// only, where an optional leading GeneralizedTime is indistinguishable
/// from the mandatory stime — so the subset **pins ctime present** (the
/// server's own clock word when the client's is unknown; the shape stays
/// unambiguous, the decode strict).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KrbError {
    /// The client time word (the server's own clock when the client's
    /// is unknown — the honest word the shape demands).
    pub ctime: KrbTime,
    pub stime: KrbTime,
    pub susec: u64,
    pub error_code: u64,
}

impl KrbError {
    /// The message into the caller's datagram buffer.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut der = Der::new(out);
        let mut content = [0u8; 64];
        let mut inner = Der::new(&mut content);
        inner.int(PVNO)?;
        inner.int(MSG_KRB_ERROR)?;
        inner.time(&self.ctime)?;
        inner.time(&self.stime)?;
        inner.int(self.susec)?;
        inner.int(self.error_code)?;
        let __l = inner.len();
        der.app(30, &content[..__l])?;
        Some(der.len())
    }

    /// The datagram's decode — the wrapper [30], the strict shape.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = DerReader::new(bytes);
        if r.peek() != Some(app(30)) {
            return None;
        }
        let mut app = r.application(30)?;
        let pvno = app.int()?;
        if pvno != PVNO {
            return None;
        }
        let msg_type = app.int()?;
        if msg_type != MSG_KRB_ERROR {
            return None;
        }
        let ctime = app.time()?;
        let stime = app.time()?;
        let susec = app.int()?;
        let error_code = app.int()?;
        if !app.is_empty() || !r.is_empty() {
            return None;
        }
        Some(Self { ctime, stime, susec, error_code })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_calendar_is_hinnants_own() {
        // The known dates: the Unix epoch, a leap year, the century's
        // non-leap (2000 IS the exception's exception — a leap year).
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2024, 2, 29), 19782);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19782), (2024, 2, 29));
        assert_eq!(days_from_civil(2100, 3, 1), days_from_civil(2100, 2, 28) + 1, "2100 is not a leap year");
        // The round-trip over a wide span.
        for days in [0i64, 1, 365, 3653, 19782, -1, -25567] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
    }

    #[test]
    fn kerberos_time_rounds_ms_and_secs() {
        // The epoch itself, and a known noon (2026-12-03T12:34:56Z =
        // 1795139696 s — the calendar's own arithmetic).
        let t = KrbTime::from_ms(0);
        assert_eq!(&t.text, b"19700101000000Z");
        let t = KrbTime::from_ms(1_796_301_296_000);
        assert_eq!(&t.text, b"20261203123456Z");
        assert_eq!(t.unix_secs(), 1_796_301_296);
        // The text's own inverse (the epoch day's own seconds).
        let t = KrbTime::from_civil(2026, 12, 3, 0, 0, 0);
        assert_eq!(t.unix_secs(), 1_796_256_000);
        assert_eq!(days_from_civil(2026, 12, 3), 20790);
    }

    #[test]
    fn the_der_writer_writes_the_manual_bytes() {
        // INTEGER 0, 127, 128, 65535, 4294967296 — the definite-length
        // discipline's own short/long forms.
        let mut buf = [0u8; 64];
        let mut der = Der::new(&mut buf);
        der.int(0).unwrap();
        der.int(127).unwrap();
        der.int(128).unwrap();
        der.int(65535).unwrap();
        der.int(0x1_0000_0000).unwrap();
        let n = der.len();
        assert_eq!(
            &buf[..n],
            &[
                0x02, 0x01, 0x00, // 0
                0x02, 0x01, 0x7F, // 127
                0x02, 0x02, 0x00, 0x80, // 128
                0x02, 0x03, 0x00, 0xFF, 0xFF, // 65535 (the leading 00: the sign word)
                0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, // 2^32
            ][..]
        );
        // The negative ad-type: -0x4D5A's minimal bytes.
        let mut buf = [0u8; 8];
        let mut der = Der::new(&mut buf);
        der.int_i64(AD_TYPE_LOCAL).unwrap();
        let n = der.len();
        assert_eq!(&buf[..n], &[0x02, 0x02, 0xB2, 0xA6][..]);
    }

    #[test]
    fn the_der_reader_walks_the_manual_bytes() {
        let bytes = [
            0x30, 0x18, // SEQUENCE {
            0x02, 0x01, 0x05, //   INTEGER 5
            0x04, 0x02, 0xAA, 0xBB, //   OCTET STRING aa bb
            0x18, 0x0F, b'2', b'0', b'2', b'6', b'1', b'2', b'0', b'3', b'1', b'2', b'3', b'4', b'5', b'6', b'Z',
            0x6E, 0x08, // } [APPLICATION 14] {
            0x02, 0x01, 0x05, //   INTEGER 5
            0x02, 0x01, 0x0E, //   INTEGER 14
            0x04, 0x00, //   OCTET STRING (empty)
            // }
        ];
        let mut outer = DerReader::new(&bytes);
        let mut seq = outer.seq().unwrap();
        assert_eq!(seq.int().unwrap(), 5);
        assert_eq!(seq.octets().unwrap(), &[0xAA, 0xBB]);
        let t = seq.time().unwrap();
        assert_eq!(&t.text, b"20261203123456Z");
        assert!(seq.is_empty(), "the SEQUENCE is fully consumed");
        let mut ap = outer.application(14).unwrap();
        assert_eq!(ap.int().unwrap(), 5);
        assert_eq!(ap.int().unwrap(), 14);
        assert_eq!(ap.octets().unwrap(), &[][..]);
        assert!(ap.is_empty());
        assert!(outer.is_empty(), "the datagram is fully consumed");
    }

    #[test]
    fn lying_shapes_refuse() {
        // A truncated content, a lying length, a wrong tag: every
        // refusal is `None`, never an overrun.
        assert!(DerReader::new(&[0x02, 0x05, 0x01]).int().is_none());
        // One TLV reads off the head; the trailing byte is the
        // whole-datum decoders' own word (`is_empty` at the end) —
        // the reader itself never overruns it.
        let mut trail = DerReader::new(&[0x02, 0x01, 0x01, 0x02]);
        assert_eq!(trail.int().expect("the first TLV"), 1);
        assert!(!trail.is_empty(), "the trailing byte is the strict decode's own catch");
        assert!(DerReader::new(&[0x04, 0x01, 0x00]).int().is_none(), "wrong tag");
        assert!(DerReader::new(&[0x18, 0x0E, b'1', b'9', b'7', b'0', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0']).time().is_none(), "14 bytes are not the time's shape");
        // A GeneralizedTime with no Z refuses.
        let no_z = *b"19700101000000X";
        assert!(DerReader::new(&[0x18, 15, no_z[0], no_z[1], no_z[2], no_z[3], no_z[4], no_z[5], no_z[6], no_z[7], no_z[8], no_z[9], no_z[10], no_z[11], no_z[12], no_z[13], no_z[14]]).time().is_none());
    }

    #[test]
    fn the_application_tags_are_the_rfcs_own() {
        // [APPLICATION n] constructed = 0x60 + n — §5.2's own table.
        assert_eq!(app(1), 0x61, "Ticket");
        assert_eq!(app(2), 0x62, "Authenticator");
        assert_eq!(app(3), 0x63, "EncTicketPart");
        assert_eq!(app(10), 0x6A, "AS-REQ");
        assert_eq!(app(11), 0x6B, "AS-REP");
        assert_eq!(app(12), 0x6C, "TGS-REQ");
        assert_eq!(app(13), 0x6D, "TGS-REP");
        assert_eq!(app(14), 0x6E, "AP-REQ");
        assert_eq!(app(25), 0x79, "EncASRepPart");
        assert_eq!(app(26), 0x7A, "EncTGSRepPart");
        assert_eq!(app(30), 0x7E, "KRB-ERROR");
        // The subset's own constants.
        assert_eq!((PVNO, ENCTYPE), (5, 20));
        assert_eq!((PA_TGS_REQ, PA_ENC_TIMESTAMP, NT_PRINCIPAL), (1, 2, 1));
        assert_eq!((KDC_ERR_PREAUTH_FAILED, KDC_ERR_C_PRINCIPAL_UNKNOWN), (24, 6));
        assert_eq!(AD_TYPE_LOCAL, -0x4D5A);
    }

    #[test]
    fn a_principal_name_is_the_one_component_word() {
        // The manual bytes: SEQUENCE { INTEGER 1, SEQUENCE {
        // GeneralString "sergey" } } — §6.2's own shape.
        let name = PrincipalName::new(b"sergey").unwrap();
        let mut buf = [0u8; 96];
        let mut der = Der::new(&mut buf);
        name.encode(&mut der).unwrap();
        let n = der.len();
        assert_eq!(
            &buf[..n],
            &[
                0x30, 0x0D, // SEQUENCE (13 content bytes)
                0x02, 0x01, 0x01, // INTEGER 1 (NT-PRINCIPAL)
                0x30, 0x08, // SEQUENCE (name-string, 8 content bytes)
                0x1B, 0x06, b's', b'e', b'r', b'g', b'e', b'y',
            ][..]
        );
        // The round-trip.
        let mut r = DerReader::new(&buf[..n]);
        let back = PrincipalName::decode(&mut r).unwrap();
        assert_eq!(back, name);
        assert!(r.is_empty());
        // Two components refuse (the subset's own pin); a name past
        // the budget refuses at the constructor.
        let mut two = buf;
        two[4] = 0x02; // a second name-type — the reader refuses
        assert!(PrincipalName::decode(&mut DerReader::new(&two[..n])).is_none());
        assert!(PrincipalName::new(&[0u8; STRING_MAX + 1]).is_none());
        assert!(PrincipalName::new(b"").is_none());
    }

    #[test]
    fn the_local_identity_is_the_three_integer_word() {
        let id = LocalIdentity { uid: 1000, gid: 100, rights: 0x1FF };
        let (bytes, len) = id.encode().unwrap();
        // The manual bytes: SEQUENCE { INTEGER 1000, INTEGER 100,
        // INTEGER 511 }.
        assert_eq!(
            &bytes[..len],
            &[0x30, 0x0B, 0x02, 0x02, 0x03, 0xE8, 0x02, 0x01, 0x64, 0x02, 0x02, 0x01, 0xFF][..]
        );
        assert_eq!(LocalIdentity::decode(&bytes[..len]).unwrap(), id);
        // A lying shape refuses (four integers are not the subset).
        let mut four = [0u8; 32];
        let mut der = Der::new(&mut four);
        der.int(1).unwrap();
        der.int(2).unwrap();
        der.int(3).unwrap();
        der.int(4).unwrap();
        let mut content = [0u8; 16];
        let mut inner = Der::new(&mut content);
        for v in [1u64, 2, 3, 4] {
            inner.int(v).unwrap();
        }
        let mut d2 = Der::new(&mut four);
        let cl = inner.len();
        d2.seq(&content[..cl]).unwrap();
        let dl = d2.len();
        assert!(LocalIdentity::decode(&four[..dl]).is_none());
    }

    fn sample_ticket() -> Ticket {
        Ticket {
            tkt_vno: PVNO,
            realm: Realm::new(b"MIMOZA").unwrap(),
            sname: PrincipalName::new(b"host/mimoza").unwrap(),
            enc_part: EncryptedData::new(&[0x42u8; 40]).unwrap(),
        }
    }

    #[test]
    fn a_ticket_round_trips_its_application_one() {
        let t = sample_ticket();
        let mut buf = [0u8; 256];
        let n = t.encode(&mut buf).unwrap();
        // The wrapper's own byte: [APPLICATION 1] = 0x61.
        assert_eq!(buf[0], 0x61);
        assert_eq!(Ticket::decode(&buf[..n]).unwrap(), t);
        // Whole-datum trailing bytes refuse.
        assert!(Ticket::decode(&buf[..n + 1]).is_none());
        // A lying vno refuses.
        let mut bad = buf;
        // tkt-vno is the first content INTEGER: tag 0x02 after the
        // app header.
        bad[2 + 0] = 0x02;
        bad[3] = 0x01;
        bad[4] = 0x04; // vno 4
        assert!(Ticket::decode(&bad[..n]).is_none());
    }

    #[test]
    fn an_as_req_round_trips_with_the_preauth() {
        let pa_ts = PaEncTs { timestamp: KrbTime::from_civil(2026, 12, 3, 12, 0, 0), usec: 0 };
        let mut plain = [0u8; 32];
        let pn = pa_ts.encode(&mut plain).unwrap();
        let pa = PaData::new(PA_ENC_TIMESTAMP, &[0xABu8; 8]).unwrap();
        let body = KdcReqBody {
            cname: Some(PrincipalName::new(b"sergey").unwrap()),
            realm: Realm::new(b"MIMOZA").unwrap(),
            sname: None,
            till: None,
            nonce: 0xDEAD_BEEF,
            etype: ENCTYPE,
        };
        let req = KdcReq::as_req(body, Some(pa));
        let mut buf = [0u8; 512];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(buf[0], app(10), "the AS-REQ wrapper");
        assert!(n < 128, "the subset's own datagram is far under the ceiling");
        let back = KdcReq::decode(&buf[..n]).unwrap();
        assert_eq!(back, req);
        // The PA-ENC-TS plaintext round-trips too.
        assert_eq!(PaEncTs::decode(&plain[..pn]).unwrap(), pa_ts);
    }

    #[test]
    fn a_tgs_req_round_trips_with_the_ap_req_padata() {
        // The PA-TGS-REQ value carries a full AP-REQ's DER.
        let ap = ApReq { ticket: sample_ticket(), authenticator: EncryptedData::new(&[7u8; 24]).unwrap() };
        let mut ap_buf = [0u8; 512];
        let ap_len = ap.encode(&mut ap_buf).unwrap();
        assert_eq!(ap_buf[0], app(14), "the AP-REQ wrapper");
        assert_eq!(&ap_buf[ap_len - 24..ap_len], &[7u8; 24], "the cipher rides the tail");
        let pa = PaData::new(PA_TGS_REQ, &ap_buf[..ap_len]).unwrap();
        let body = KdcReqBody {
            cname: None,
            realm: Realm::new(b"MIMOZA").unwrap(),
            sname: Some(PrincipalName::new(b"host/mimoza").unwrap()),
            till: None,
            nonce: 7,
            etype: ENCTYPE,
        };
        let req = KdcReq::tgs_req(body, Some(pa));
        let mut buf = [0u8; 1024];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(buf[0], app(12), "the TGS-REQ wrapper");
        let back = KdcReq::decode(&buf[..n]).unwrap();
        assert_eq!(back, req);
        // The nested AP-REQ decodes out of the padata's value.
        let ap_back = ApReq::decode(back.padata.unwrap().value_bytes()).unwrap();
        assert_eq!(ap_back, ap);
    }

    fn sample_rep() -> KdcRep {
        KdcRep {
            msg_type: MSG_AS_REP,
            crealm: Realm::new(b"MIMOZA").unwrap(),
            cname: PrincipalName::new(b"sergey").unwrap(),
            ticket: sample_ticket(),
            enc_part: EncryptedData::new(&[0x11u8; 56]).unwrap(),
        }
    }

    #[test]
    fn an_as_rep_round_trips() {
        let rep = sample_rep();
        let mut buf = [0u8; 512];
        let n = rep.encode(&mut buf).unwrap();
        assert_eq!(buf[0], app(11), "the AS-REP wrapper");
        let back = KdcRep::decode(&buf[..n]).unwrap();
        assert_eq!(back, rep);
        // A TGS-REP is the same shape on the [13] wrapper.
        let tgs = KdcRep { msg_type: MSG_TGS_REP, ..rep };
        let n = tgs.encode(&mut buf).unwrap();
        assert_eq!(buf[0], app(13));
        assert_eq!(KdcRep::decode(&buf[..n]).unwrap(), tgs);
        // A mismatched wrapper refuses.
        assert!(KdcRep::decode(&[0x6E, 0x00]).is_none(), "an AP-REQ wrapper is not a REP");
    }

    #[test]
    fn an_authenticator_round_trips_with_the_cksum() {
        let ck = Checksum::new_hmac(&[0x5Au8; 24]).unwrap();
        assert_eq!(ck.cksumtype, Checksum::CKSUMTYPE);
        let auth = Authenticator {
            crealm: Realm::new(b"MIMOZA").unwrap(),
            cname: PrincipalName::new(b"sergey").unwrap(),
            cksum: Some(ck),
            cusec: 999_999,
            ctime: KrbTime::from_civil(2026, 12, 3, 12, 34, 56),
        };
        let mut buf = [0u8; 256];
        let n = auth.encode(&mut buf).unwrap();
        assert_eq!(buf[0], app(2), "the Authenticator wrapper");
        let back = Authenticator::decode(&buf[..n]).unwrap();
        assert_eq!(back, auth);
        // Without the cksum: the INTEGER follows the name directly.
        let bare = Authenticator { cksum: None, ..auth };
        let n = bare.encode(&mut buf).unwrap();
        assert_eq!(Authenticator::decode(&buf[..n]).unwrap(), bare);
    }

    #[test]
    fn the_rep_parts_round_trip_on_their_own_wrappers() {
        for (word, tag) in [(25, app(25)), (26, app(26))] {
            let part = KdcRepPart {
                msg_type: word,
                key: EncryptionKey::new(&[0x9Du8; 32]).unwrap(),
                nonce: 0xDEAD_BEEF,
                authtime: KrbTime::from_civil(2026, 12, 3, 12, 0, 0),
                endtime: KrbTime::from_civil(2026, 12, 4, 12, 0, 0),
                srealm: Realm::new(b"MIMOZA").unwrap(),
                sname: PrincipalName::new(b"host/mimoza").unwrap(),
            };
            let mut buf = [0u8; 256];
            let n = part.encode(&mut buf).unwrap();
            assert_eq!(buf[0], tag);
            assert_eq!(KdcRepPart::decode(&buf[..n]).unwrap(), part);
        }
    }

    #[test]
    fn an_enc_ticket_part_round_trips_the_local_identity() {
        let part = EncTicketPart {
            key: EncryptionKey::new(&[0x77u8; 32]).unwrap(),
            crealm: Realm::new(b"MIMOZA").unwrap(),
            cname: PrincipalName::new(b"sergey").unwrap(),
            authtime: KrbTime::from_civil(2026, 12, 3, 12, 0, 0),
            endtime: KrbTime::from_civil(2026, 12, 4, 12, 0, 0),
            authorization_data: Some(LocalIdentity { uid: 1000, gid: 100, rights: 0x1FF }),
        };
        let mut buf = [0u8; 512];
        let n = part.encode(&mut buf).unwrap();
        assert_eq!(buf[0], app(3), "the EncTicketPart wrapper");
        let back = EncTicketPart::decode(&buf[..n]).unwrap();
        assert_eq!(back, part);
        // The negative ad-type's own bytes ride the element.
        assert!(buf[..n].windows(3).any(|w| w == [0x02, 0x02, 0xB2]), "the -0x4D5A INTEGER");
        // Without the authorization-data: the optional word drops.
        let bare = EncTicketPart { authorization_data: None, ..part };
        let n = bare.encode(&mut buf).unwrap();
        assert_eq!(EncTicketPart::decode(&buf[..n]).unwrap(), bare);
    }

    #[test]
    fn a_krb_error_round_trips_the_code() {
        let err = KrbError {
            ctime: KrbTime::from_civil(2026, 12, 3, 12, 0, 0),
            stime: KrbTime::from_civil(2026, 12, 3, 12, 0, 1),
            susec: 42,
            error_code: KDC_ERR_PREAUTH_FAILED,
        };
        let mut buf = [0u8; 96];
        let n = err.encode(&mut buf).unwrap();
        assert_eq!(buf[0], app(30), "the KRB-ERROR wrapper");
        assert_eq!(KrbError::decode(&buf[..n]).unwrap(), err);
        // The subset pins ctime present (the universal tags cannot
        // tell an optional leading time from the mandatory stime) —
        // a time-less shape is a lie the decoder refuses.
        let mut short = [0u8; 96];
        let mut der = Der::new(&mut short);
        let mut content = [0u8; 48];
        let mut inner = Der::new(&mut content);
        inner.int(PVNO).unwrap();
        inner.int(MSG_KRB_ERROR).unwrap();
        inner.time(&err.stime).unwrap();
        inner.int(err.susec).unwrap();
        inner.int(err.error_code).unwrap();
        let cl = inner.len();
        der.app(30, &content[..cl]).unwrap();
        let dl = der.len();
        assert!(KrbError::decode(&short[..dl]).is_none(), "no ctime is not this subset's shape");
    }

    #[test]
    fn lying_messages_refuse_whole() {
        // A truncated datagram, a wrong wrapper, trailing garbage: the
        // strict codec's own words.
        let rep = sample_rep();
        let mut buf = [0u8; 512];
        let n = rep.encode(&mut buf).unwrap();
        assert!(KdcRep::decode(&buf[..n - 1]).is_none(), "truncated refuses");
        // Trailing bytes after a whole message refuse.
        let mut long = [0u8; 514];
        long[..n].copy_from_slice(&buf[..n]);
        long[n] = 0x00;
        assert!(KdcRep::decode(&long[..n + 1]).is_none(), "trailing garbage refuses");
        // A zero-length datagram refuses every decoder.
        assert!(KdcReq::decode(&[]).is_none());
        assert!(KdcRep::decode(&[]).is_none());
        assert!(ApReq::decode(&[]).is_none());
        assert!(KrbError::decode(&[]).is_none());
    }
}
