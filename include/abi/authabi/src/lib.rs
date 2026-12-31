//! AUTH_ABI — the SRV.Auth protocol (docs/servers.md §13): the
//! machine's principal authority, the OS/2-UPM-style layer over
//! principals (kernel/docs/roadmap.md T7). A **logon is the issuance
//! of a capability bundle** — the server verifies the caller against
//! its principal store and mints the session's service capabilities
//! under the caller's own brand (the per-brand isolation convention:
//! every downstream server keeps its handle tables per brand).
//!
//! ## Identity — the brand, never the word
//!
//! The server identifies a caller by the **brand of the caller's cap**
//! to its service endpoint (the value `SYS_WAIT` returns for a
//! delivered CALL — the same fact SRV.FS builds its per-brand handle
//! tables on). No ambient authority: a session belongs to a brand, and
//! every session-scoped request is checked against the calling brand.
//!
//! ## Message layout (the invocation convention: 4 data + 4 cap slots)
//!
//! ```text
//! LOGON:      data = [op, tag, name0, name1]   the name inline,
//!             ≤15 bytes + NUL across two slots (the FS path
//!             convention); an empty name = the store's default
//!             principal (BETA's single-user shape)
//!             caps  = [credential frame | VOID, -, -, -]
//!             reply data = [tag, status, session, bundle_len]
//! BUNDLE_CAP: data = [op, tag, session, index]
//!             reply data = [tag, status, bundle_len, 0]
//!             reply caps = [minted cap, -, -, -]  (cap transfer)
//! LOGOFF:     data = [op, tag, session, 0]
//!             reply data = [tag, status, 0, 0]
//! WHOAMI:     data = [op, tag, 0, 0]
//!             reply data = [tag, status, uid, gid]
//! RIGHTS:     data = [op, tag, 0, 0]
//!             reply data = [tag, status, rights, 0]
//! USER_RIGHTS: data = [op, tag, uid, 0]
//!             reply data = [tag, status, rights, session]
//!             (the user's oldest open session)
//! SESSION_LIVE: data = [op, tag, session, 0]
//! ```
//!
//! The bundle's caps are **minted per `BUNDLE_CAP` call** (a fresh
//! derivation of one of the server's own service grants, branded with
//! the caller's brand — the same mechanics `DEV_CLAIM` uses), and the
//! session tracks every mint so `LOGOFF` revokes the whole set. The
//! server's **own** service endpoint is never a bundle source: a
//! session that could mint sessions would escalate itself.
//!
//! ## The server birthright (entry slots, appended-from-the-end rule)
//!
//! | slot | grant |
//! |---|---|
//! | `arg + 0` | the server's own proc cap (self-`SYS_MAP`, mint target) |
//! | `arg + 1` | the service endpoint (brand [`AUTH_SERVICE_BRAND`]) |
//! | `arg + 2` | the module window (read-only — the `auth.*` facts) |
//! | `arg + 3` | the server pool |
//!
//! The bundle's sources are the server's *other* endpoint caps (the
//! boot config's `connect` grants) — discovered by `SYS_CAP_ENUM`
//! kind + brand, never by position.

#![no_std]

/// The user plane (include/proto/users.nidl): opcodes 32 and up on the same door.
pub mod users;

/// The protocol version this crate speaks.
pub const AUTH_VERSION: u64 = 1;

/// The void capability id.
pub const VOID_CAP: u64 = u64::MAX;

// ---------------------------------------------------------------------------
// Request opcodes (stable — never renumber)
// ---------------------------------------------------------------------------

/// `LOGON`: verify the caller, bind a session, arm its bundle.
pub const AUTH_OP_LOGON: u64 = 1;
/// `BUNDLE_CAP`: one minted bundle cap, by index (cap transfer).
pub const AUTH_OP_BUNDLE_CAP: u64 = 2;
/// `LOGOFF`: retire a session; every minted cap is revoked.
pub const AUTH_OP_LOGOFF: u64 = 3;
/// `WHOAMI`: the calling brand's principal projection (uid/gid).
pub const AUTH_OP_WHOAMI: u64 = 4;
/// `RIGHTS` (2026-11-15, the application-plane round): the session's
/// principal rights mask — the word a session owner (the future
/// shell) reads as its ceiling before conveying service caps to an
/// application. The bit meanings are the consumers' dictionary (the
/// application manager's `fs`/`net`/`timer` plane); auth stores and
/// projects the word opaquely — the admin record's default is every
/// bit ([`AUTH_RIGHTS_ALL`]). `WHOAMI`'s exact session shape: the
/// calling brand's own session (auto-bound in `auto`), never a
/// caller-named id.
pub const AUTH_OP_RIGHTS: u64 = 5;
/// `USER_RIGHTS` (2026-12-14): the rights mask of the user `uid`
/// (`data[2]`) as long as that user has an open session, whoever holds
/// it; [`AUTH_E_NO_SESSION`] otherwise. The application manager asks it
/// at every launch: the ceiling of the programs a user's file session
/// starts. Works for every source (local, AUTHR, Kerberos): the answer
/// is the session's projection, never the store's.
pub const AUTH_OP_USER_RIGHTS: u64 = 6;
/// `SESSION_LIVE`: whether the session `data[2]` is open ([`AUTH_OK`]
/// or [`AUTH_E_NO_SESSION`]), whoever holds it. On success word0 gives its service rights.
pub const AUTH_OP_SESSION_LIVE: u64 = 7;

// ---------------------------------------------------------------------------
// Reply status codes (stable — never renumber; ride the reply, not r0)
// ---------------------------------------------------------------------------

/// Success.
pub const AUTH_OK: u64 = 0;
/// The opcode is not one this server speaks.
pub const AUTH_E_BAD_OPCODE: u64 = 1;
/// The session id names no live session (or it is another brand's).
pub const AUTH_E_BAD_SESSION: u64 = 2;
/// The bundle index is past the bundle's end.
pub const AUTH_E_BOUNDS: u64 = 3;
/// The credential did not verify against the store.
pub const AUTH_E_BAD_CREDENTIAL: u64 = 4;
/// The calling brand holds no session and the mode demands a logon.
pub const AUTH_E_NO_SESSION: u64 = 5;
/// The server's own bookkeeping ran out of room.
pub const AUTH_E_NO_MEMORY: u64 = 6;
/// A policy refusal (a logon the store refused for shape, a mint the
/// kernel refused).
pub const AUTH_E_REFUSED: u64 = 7;
/// The credential verified, but the account must choose a new password
/// first (USER_PASSWORD on the user plane); no session was opened.
pub const AUTH_E_MUST_CHANGE: u64 = 8;

/// The principal rights word's every-bit default — the BETA admin
/// holds the whole dictionary (a single-user machine's owner). The
/// bits' meanings live with their consumers; auth only projects the
/// word (the ceiling is data, not authority — authority still flows
/// exclusively through conveyed capabilities).
pub const AUTH_RIGHTS_ALL: u64 = 0xFFFF_FFFF;

// ---------------------------------------------------------------------------
// Brands and variables
// ---------------------------------------------------------------------------

/// The brand the server mints *its* service endpoint with (the
/// discovery twin — the server's receive side, found by brand, not
/// position; the boot config's `connect` consumers mint their client
/// caps under their own choice).
pub const AUTH_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"asrv") as u64;

/// The `auth.*` variable names the loader publishes (the facts the
/// server's module window carries). The namespace is reserved: a
/// config declaration there is a boot refusal.
pub const VAR_MODE: &str = "auth.mode";
/// The users' namespace prefix: the base's records ride the facts
/// `auth.user.<i>.name` / `.uid` / `.gid` / `.rights` / `.cred` for
/// `i` in `0..USERS_MAX`. There is no admin role — the machine has
/// **users with defined access** (the capability model's stance): the
/// rights mask *is* the access, the index is not.
pub const VAR_USERS: &str = "auth.user";
/// The users' namespace's bound (matches `authcore`'s
/// `PRINCIPALS_MAX` — the store's fixed budget; the walk stops at the
/// first absent name, a record past the bound is a boot refusal).
pub const USERS_MAX: usize = 8;
/// The default user record's facts (index 0's defaults — absent
/// `auth.user.0.name` seeds one credential-less `user` record).
pub const DEFAULT_USER_NAME: &str = "user";
pub const DEFAULT_USER_UID: u32 = 1000;
pub const DEFAULT_USER_GID: u32 = 1000;

/// The mode dictionary (a closed set — the chooser refuses unknown
/// names, the timer's `timer.backend` discipline).
/// `auto` — the BETA shape: every connecting brand is bound to the
/// store's default principal (user 0) without a credential.
/// `logon` — the interactive shape: no session before a verified
/// `LOGON` (the session manager's world).
pub const MODE_AUTO: &str = "auto";
pub const MODE_LOGON: &str = "logon";
/// `setup` — `logon` for a system nobody has an account on yet: the facts
/// name no user, the store starts empty and the login program asks for the
/// owner's name and password (`USER_ADD` without an actor).
pub const MODE_SETUP: &str = "setup";

// ---------------------------------------------------------------------------
// The remote-source facts (AUTH-REMOTE-DESIGN §4, iter5's round)
// ---------------------------------------------------------------------------

/// The logon authority's source — the fact that picks the gate the
/// composition wires (`local` = today's FixedStore world; the remote
/// words name the remote rounds' sources). Absent fact = `Local` (the
/// no-surprise world); an unknown word is the closed dictionary's
/// refusal.
pub const VAR_SOURCE: &str = "auth.source";
/// The AUTHR server's address (packed IPv4 — the `ip_pack` word, e.g.
/// `10.0.0.2` = 0x0200000A; dotted is the loader's own spelling to
/// write, the packed word is the machine's).
pub const VAR_AUTHR_IP: &str = "auth.authr_ip";
/// The AUTHR server's port (default 8899 — [`authrabi::PORT`]'s own
/// word, restated here so the reader needs no cross-crate constant).
pub const VAR_AUTHR_PORT: &str = "auth.authr_port";
/// The Kerberos KDC's address (packed IPv4).
pub const VAR_KDC_IP: &str = "auth.kdc_ip";
/// The Kerberos realm (the principal and salt word — uppercase, the
/// RFC's own convention, spelled by the loader).
pub const VAR_REALM: &str = "auth.realm";
/// The host principal's long-term key, 64 hex characters = 32 bytes
/// (the key srv-auth decrypts Tickets with — the host/mimoza shape;
/// its provenance is the protected-store round, KERNEL-REQUESTS).
pub const VAR_HOSTKEY: &str = "auth.hostkey";

/// The AUTHR server's post-quantum public key (ML-KEM-768 ek, 2368
/// hex characters = 1184 bytes) — the CLIENT side's fact: the trusted
/// out-of-band channel binding (no directory, no fingerprint
/// protocol yet — the facts page is the only v1 distribution).
pub const VAR_PQEK: &str = "auth.pqek";

/// The AUTHR server's post-quantum keygen seed (`d ‖ z`, 128 hex
/// characters = 64 bytes) — the SERVER side's own secret (the boot
/// mints the ML-KEM pair from it once; the fact never leaves the
/// server's facts page).
pub const VAR_PQSEED: &str = "auth.pqseed";

/// The remote-source dictionary's words (the closed set).
pub const SOURCE_LOCAL: &str = "local";
pub const SOURCE_AUTHR: &str = "authr";
pub const SOURCE_KERBEROS: &str = "kerberos";
pub const SOURCE_KERBEROS_LOCAL: &str = "kerberos+local";

/// The logon authority's source (the closed dictionary behind
/// `auth.source` — the composition's own word; the dictionary strings
/// and this type live together so they cannot drift).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The local FixedStore (today's world — the absent fact's own
    /// answer, no surprise).
    Local,
    /// The AUTHR server (the third gate's own protocol; unreachable →
    /// the local degrade).
    Authr,
    /// Kerberos (the KDC round; fail-closed — a refusal is the
    /// answer, no degrade).
    Kerberos,
    /// Kerberos with the local degrade (the `kerberos+local` word).
    KerberosLocal,
}

impl Source {
    /// The closed dictionary lookup: the `auth.source` string's
    /// world. `None` — an unknown name (the loader and the server
    /// disagreeing; refuse, never guess).
    pub fn from_name(name: &str) -> Option<Source> {
        match name {
            SOURCE_LOCAL => Some(Source::Local),
            SOURCE_AUTHR => Some(Source::Authr),
            SOURCE_KERBEROS => Some(Source::Kerberos),
            SOURCE_KERBEROS_LOCAL => Some(Source::KerberosLocal),
            _ => None,
        }
    }

    /// Whether the source names a remote authority (the composition's
    /// own wiring demand: the `NET_SERVICE_BRAND` grant and the pool).
    pub const fn is_remote(self) -> bool {
        !matches!(self, Source::Local)
    }
}

/// The AUTHR server's port (the protocol's own word, restated for the
/// facts reader's default; `authrabi::PORT` and this agree by test).
pub const AUTHR_PORT_DEFAULT: u64 = 8899;

/// The hostkey fact's exact shape: 64 hex characters = 32 bytes.
pub const HOSTKEY_HEX_LEN: usize = 64;
/// The hostkey bytes (the AES-256 key length — RFC 8009's own word).
pub const HOSTKEY_BYTES: usize = 32;
/// The PQ ek fact's shape: 2 × 1184 hex characters (ML-KEM-768's ek).
pub const PQEK_HEX_LEN: usize = 2 * 1184;
/// The ek bytes (ML-KEM-768's encapsulation key, FIPS 203's table).
pub const PQEK_BYTES: usize = 1184;
/// The PQ seed fact's shape: 2 × 64 hex characters (`d ‖ z`).
pub const PQSEED_HEX_LEN: usize = 128;
/// The seed bytes (ML-KEM.KeyGen's deterministic `(d, z)`).
pub const PQSEED_BYTES: usize = 64;

/// The logon policy the `auth.mode` fact selects (the closed
/// dictionary's worlds — the dictionary strings and this type live
/// together so they cannot drift).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// BETA's shape: a connecting brand's identity read (`WHOAMI`)
    /// binds the store's default principal (user 0) without a
    /// credential. Authority still flows through explicit sessions.
    Auto,
    /// The interactive shape: no session before a verified `LOGON`
    /// (the session manager's world).
    Logon,
}

impl Mode {
    /// The closed dictionary lookup: the `auth.mode` string's world.
    /// `None` — an unknown name (the loader and the server
    /// disagreeing; refuse, never guess).
    pub fn from_name(name: &str) -> Option<Mode> {
        match name {
            MODE_AUTO => Some(Mode::Auto),
            MODE_LOGON | MODE_SETUP => Some(Mode::Logon),
            _ => None,
        }
    }
}

/// The inline name's byte budget (two data slots, the last byte is the
/// NUL — the FS path convention).
pub const NAME_MAX: usize = 15;

/// The LOGON credential's byte budget (the NUL-trimmed secret the
/// conveyed frame's first page carries — the store's own bound,
/// `authcore`'s `CRED_MAX`; the gate refuses longer anyway, the
/// budget is the protocol's own word so the client side can shape
/// its prompt's buffer without importing the server's crate).
pub const CRED_MAX: usize = 64;

/// Packs an inline name into the two data slots (`name0`, `name1`):
/// the bytes little-endian across the words, NUL-padded. A name of
/// [`NAME_MAX`] bytes or more is refused (the NUL must survive).
pub fn name_to_words(name: &str) -> Option<(u64, u64)> {
    let bytes = name.as_bytes();
    if bytes.len() > NAME_MAX {
        return None;
    }
    let mut buf = [0u8; 16];
    buf[..bytes.len()].copy_from_slice(bytes);
    let mut w0 = [0u8; 8];
    let mut w1 = [0u8; 8];
    w0.copy_from_slice(&buf[..8]);
    w1.copy_from_slice(&buf[8..]);
    Some((u64::from_le_bytes(w0), u64::from_le_bytes(w1)))
}

/// Unpacks the two data slots into a caller-owned buffer (the words
/// are read out into the reader's own memory — nothing borrows the
/// packed form). Returns the name's byte length, or `None` when the
/// buffer is too small.
pub fn words_to_name_into(w0: u64, w1: u64, out: &mut [u8]) -> Option<usize> {
    let mut packed = [0u8; 16];
    packed[..8].copy_from_slice(&w0.to_le_bytes());
    packed[8..].copy_from_slice(&w1.to_le_bytes());
    let end = packed.iter().position(|&b| b == 0).unwrap_or(packed.len());
    if end > out.len() {
        return None;
    }
    out[..end].copy_from_slice(&packed[..end]);
    Some(end)
}

// ---------------------------------------------------------------------------
// Request / reply
// ---------------------------------------------------------------------------

/// One decoded request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: u64,
    /// The caller's correlation id (echoed in the reply).
    pub tag: u64,
    /// `LOGON`: the inline name's two packed slots. Else zero.
    pub name: (u64, u64),
    /// `LOGON`: the credential frame (cap transfer), [`VOID_CAP`] when
    /// none. `BUNDLE_CAP`, `LOGOFF`: the session id. `USER_RIGHTS`: the uid.
    pub arg: u64,
    /// `BUNDLE_CAP`: the bundle index. Else zero.
    pub index: u64,
    /// The calling brand's cap (the delivery's brand word — the
    /// server's identification, not a client-chosen word).
    pub brand: u64,
}

impl Request {
    /// Encodes the request into the invocation payload (the client's
    /// side; the brand is the server's own observation, never sent).
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        let cred = if self.opcode == AUTH_OP_LOGON {
            self.arg
        } else {
            VOID_CAP
        };
        *data = match self.opcode {
            AUTH_OP_LOGON => [self.opcode, self.tag, self.name.0, self.name.1],
            AUTH_OP_BUNDLE_CAP => [self.opcode, self.tag, self.arg, self.index],
            AUTH_OP_LOGOFF | AUTH_OP_USER_RIGHTS | AUTH_OP_SESSION_LIVE => [self.opcode, self.tag, self.arg, 0],
            _ => [self.opcode, self.tag, 0, 0],
        };
        // `RIGHTS` carries no words (the session is the calling
        // brand's, like `WHOAMI`).
        *caps = [cred, VOID_CAP, VOID_CAP, VOID_CAP];
    }

    /// Decodes the request from a delivered invocation (the four data
    /// slots, the four cap slots) plus the delivery's brand word. The
    /// `LOGON` credential frame rides `caps[0]` (a void slot = no
    /// credential); the other opcodes carry their word in the slots.
    pub fn decode(data: &[u64; 4], caps: &[u64; 4], brand: u64) -> Self {
        let opcode = data[0];
        Self {
            opcode,
            tag: data[1],
            name: (data[2], data[3]),
            arg: match opcode {
                AUTH_OP_LOGON => match caps[0] {
                    0 => VOID_CAP,
                    cap => cap,
                },
                AUTH_OP_BUNDLE_CAP | AUTH_OP_LOGOFF | AUTH_OP_USER_RIGHTS | AUTH_OP_SESSION_LIVE => data[2],
                _ => 0,
            },
            index: match opcode {
                AUTH_OP_BUNDLE_CAP => data[3],
                _ => 0,
            },
            brand,
        }
    }

    /// Whether the opcode is one this protocol defines.
    pub const fn known_opcode(&self) -> bool {
        matches!(
            self.opcode,
            AUTH_OP_LOGON | AUTH_OP_BUNDLE_CAP | AUTH_OP_LOGOFF | AUTH_OP_WHOAMI
                | AUTH_OP_RIGHTS | AUTH_OP_USER_RIGHTS | AUTH_OP_SESSION_LIVE
        )
    }

    /// The per-opcode word validation the server runs first.
    pub fn validate(&self) -> Result<(), u64> {
        if !self.known_opcode() {
            return Err(AUTH_E_BAD_OPCODE);
        }
        Ok(())
    }
}

/// One reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub tag: u64,
    /// `AUTH_OK` or one of the `AUTH_E_*` codes.
    pub status: u64,
    /// `LOGON`: the session id. `BUNDLE_CAP`/`WHOAMI`: see below.
    pub word0: u64,
    /// `LOGON`/`BUNDLE_CAP`: the bundle's length. `WHOAMI`: the gid.
    pub word1: u64,
}

impl Reply {
    pub const fn err(tag: u64, status: u64) -> Self {
        Self { tag, status, word0: 0, word1: 0 }
    }

    /// `LOGON`'s success: the session id and the bundle's length.
    pub const fn logged_in(tag: u64, session: u64, bundle_len: u64) -> Self {
        Self { tag, status: AUTH_OK, word0: session, word1: bundle_len }
    }

    /// `BUNDLE_CAP`'s success: the bundle's length (the minted cap
    /// rides the reply's cap slots, not the words).
    pub const fn bundle_cap(tag: u64, bundle_len: u64) -> Self {
        Self { tag, status: AUTH_OK, word0: bundle_len, word1: 0 }
    }

    /// `WHOAMI`'s success: the uid and the gid.
    pub const fn identity(tag: u64, uid: u64, gid: u64) -> Self {
        Self { tag, status: AUTH_OK, word0: uid, word1: gid }
    }

    /// `RIGHTS`' success: the principal's rights mask (word0; word1
    /// reserved 0).
    pub const fn rights(tag: u64, mask: u64) -> Self {
        Self { tag, status: AUTH_OK, word0: mask, word1: 0 }
    }

    pub const fn accepted(tag: u64) -> Self {
        Self { tag, status: AUTH_OK, word0: 0, word1: 0 }
    }

    /// Decodes the reply from a return payload (the encode's mirror).
    pub const fn decode(data: &[u64; 4]) -> Self {
        Self { tag: data[0], status: data[1], word0: data[2], word1: data[3] }
    }

    /// Encodes the reply into the return payload.
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.tag, self.status, self.word0, self.word1];
        *caps = [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP];
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_words_are_stable() {
        assert_eq!(AUTH_OP_LOGON, 1);
        assert_eq!(AUTH_OP_BUNDLE_CAP, 2);
        assert_eq!(AUTH_OP_LOGOFF, 3);
        assert_eq!(AUTH_OP_WHOAMI, 4);
        assert_eq!(AUTH_OP_RIGHTS, 5);
        assert_eq!(AUTH_RIGHTS_ALL, 0xFFFF_FFFF);
        assert_eq!(AUTH_OK, 0);
        assert_eq!(AUTH_E_BAD_OPCODE, 1);
        assert_eq!(AUTH_E_BAD_SESSION, 2);
        assert_eq!(AUTH_E_BOUNDS, 3);
        assert_eq!(AUTH_E_BAD_CREDENTIAL, 4);
        assert_eq!(AUTH_E_NO_SESSION, 5);
        assert_eq!(AUTH_E_NO_MEMORY, 6);
        assert_eq!(AUTH_E_REFUSED, 7);
        assert_eq!(AUTH_SERVICE_BRAND, u32::from_le_bytes(*b"asrv") as u64);
        assert_eq!(NAME_MAX, 15);
        assert_eq!(CRED_MAX, 64, "the credential frame's budget — authcore's own bound");
    }

    #[test]
    fn the_source_dictionary_is_closed() {
        // The four words name their worlds; anything else refuses
        // (the loader and the server disagreeing, never a guess).
        assert_eq!(Source::from_name(SOURCE_LOCAL), Some(Source::Local));
        assert_eq!(Source::from_name(SOURCE_AUTHR), Some(Source::Authr));
        assert_eq!(Source::from_name(SOURCE_KERBEROS), Some(Source::Kerberos));
        assert_eq!(Source::from_name(SOURCE_KERBEROS_LOCAL), Some(Source::KerberosLocal));
        assert_eq!(Source::from_name("ldap"), None);
        assert_eq!(Source::from_name(""), None);
        // The remote marker: the composition's wiring demand.
        assert!(!Source::Local.is_remote());
        assert!(Source::Authr.is_remote());
        assert!(Source::Kerberos.is_remote());
        assert!(Source::KerberosLocal.is_remote());
        // The port default agrees with the AUTHR protocol's own word
        // (the reader's default cannot drift from the wire).
        assert_eq!(AUTHR_PORT_DEFAULT, 8899);
        // The hostkey fact's shape: 64 hex characters = 32 bytes.
        assert_eq!(HOSTKEY_HEX_LEN, 2 * HOSTKEY_BYTES);
        assert_eq!(HOSTKEY_BYTES, 32);
        // The PQ facts' shapes: the ek and the seed.
        assert_eq!(PQEK_HEX_LEN, 2 * PQEK_BYTES);
        assert_eq!(PQEK_BYTES, 1184);
        assert_eq!(PQSEED_HEX_LEN, 2 * PQSEED_BYTES);
        assert_eq!(PQSEED_BYTES, 64);
    }

    #[test]
    fn names_pack_and_unpack_within_the_slots() {
        let (w0, w1) = name_to_words("admin").unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(words_to_name_into(w0, w1, &mut buf), Some(5));
        assert_eq!(&buf[..5], b"admin");
        // Fifteen bytes fit; sixteen do not (the NUL must survive).
        let full = "abcdefghijklmno";
        assert_eq!(full.len(), NAME_MAX);
        assert!(name_to_words(full).is_some());
        assert!(name_to_words("abcdefghijklmnop").is_none());
    }

    #[test]
    fn requests_round_trip_the_invocation_payload() {
        // LOGON: the name rides the data slots, the credential frame
        // the first cap slot.
        let req = Request {
            opcode: AUTH_OP_LOGON,
            tag: 0xC0FFEE,
            name: name_to_words("admin").unwrap(),
            arg: 0x42, // the credential frame
            index: 0,
            brand: 0,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data[0], AUTH_OP_LOGON);
        assert_eq!(data[1], 0xC0FFEE);
        assert_eq!(caps[0], 0x42);
        // The decode is the encode's mirror (the brand is the
        // delivery's word, not a client-chosen one).
        let back = Request::decode(&data, &caps, 0xBEEF);
        assert_eq!(back.tag, 0xC0FFEE);
        assert_eq!(back.name, req.name);
        assert_eq!(back.arg, 0x42);
        assert_eq!(back.brand, 0xBEEF);
        // A void (zero) cap slot decodes as absent.
        let bare = Request::decode(&data, &[0, 0, 0, 0], 0);
        assert_eq!(bare.arg, VOID_CAP);

        // BUNDLE_CAP: the session and the index in the data slots.
        let b = Request {
            opcode: AUTH_OP_BUNDLE_CAP,
            tag: 7,
            name: (0, 0),
            arg: 3, // session
            index: 1,
            brand: 0,
        };
        b.encode(&mut data, &mut caps);
        assert_eq!(data, [AUTH_OP_BUNDLE_CAP, 7, 3, 1]);
        assert_eq!(caps[0], VOID_CAP);
        assert_eq!(b.validate(), Ok(()));

        // WHOAMI carries nothing.
        let w = Request { opcode: AUTH_OP_WHOAMI, tag: 9, name: (0, 0), arg: 0, index: 0, brand: 0 };
        w.encode(&mut data, &mut caps);
        assert_eq!(data, [AUTH_OP_WHOAMI, 9, 0, 0]);
        assert_eq!(w.validate(), Ok(()));
        // An unknown opcode refuses.
        assert_eq!(Request { opcode: 9, tag: 0, name: (0, 0), arg: 0, index: 0, brand: 0 }.validate(),
            Err(AUTH_E_BAD_OPCODE));
    }

    #[test]
    fn replies_encode_their_words() {
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        Reply::logged_in(5, 0x15, 3).encode(&mut data, &mut caps);
        assert_eq!(data, [5, AUTH_OK, 0x15, 3]);
        assert_eq!(caps, [VOID_CAP; 4]);
        Reply::identity(6, 0, 0).encode(&mut data, &mut caps);
        assert_eq!(data, [6, AUTH_OK, 0, 0]);
        Reply::err(7, AUTH_E_BAD_CREDENTIAL).encode(&mut data, &mut caps);
        assert_eq!(data[1], AUTH_E_BAD_CREDENTIAL);
        // The decode is the encode's mirror.
        assert_eq!(Reply::decode(&data), Reply::err(7, AUTH_E_BAD_CREDENTIAL));
        let mut d2 = [0u64; 4];
        Reply::logged_in(5, 0x15, 3).encode(&mut d2, &mut caps);
        assert_eq!(Reply::decode(&d2), Reply::logged_in(5, 0x15, 3));
    }
}
