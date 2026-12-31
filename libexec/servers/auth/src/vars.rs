//! The module window's `VarTable` reader — the server-side half of the
//! loader's flatten (the same discipline as the timer's facts: the
//! frozen FNV-1a lookup, bounds-checked, a lying window refuses, never
//! overruns).
//!
//! The `auth.*` namespace: `auth.mode` (the closed dictionary —
//! `auto` is the BETA shape, `logon` the interactive one, `setup` the
//! interactive one of a system without accounts) and the
//! users' records `auth.user.<i>.name` / `.uid` / `.gid` / `.rights` /
//! `.cred` for `i` in `0..USERS_MAX`. **There is no admin role**: the
//! machine has users with defined access, and the access *is* the
//! rights mask — the index is not. The walk stops at the first absent
//! name; an absent `auth.user.0.name` seeds the documented default
//! record (`user` / 1000 / 1000, the whole dictionary — the BETA
//! owner). **An undeclared mask is no rights, not all rights**: only
//! index 0 defaults to [`authabi::AUTH_RIGHTS_ALL`], every later user
//! must be *granted* its bits. The dictionary strings and the `Mode`
//! type live together in `authabi` — one artifact, no drift.

extern crate alloc;

use boot_protocol::vars::VarWindow;
use boot_protocol::VarError;
use authabi::{
    DEFAULT_USER_GID, DEFAULT_USER_NAME, DEFAULT_USER_UID, USERS_MAX, VAR_USERS, Mode,
    AUTH_RIGHTS_ALL, MODE_SETUP, VAR_MODE, AUTHR_PORT_DEFAULT, HOSTKEY_BYTES, HOSTKEY_HEX_LEN, Source,
    VAR_AUTHR_IP, VAR_AUTHR_PORT, VAR_HOSTKEY, VAR_KDC_IP, VAR_REALM, VAR_SOURCE,
    PQEK_BYTES, PQEK_HEX_LEN, PQSEED_BYTES, PQSEED_HEX_LEN, VAR_PQEK, VAR_PQSEED,
};

/// The realm's own budget (krbabi's word — the DER codec's own
/// `REALM_MAX`, restated here so the facts reader needs no cross-crate
/// constant to size its fixed buffer).
pub const REALM_MAX: usize = 64;

/// One user record's facts (the constructor's input — borrowed; the
/// store copies into its fixed slots).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserSpec<'a> {
    pub name: &'a str,
    pub uid: u32,
    pub gid: u32,
    /// The user's rights mask (fail-closed: absent = no bits, except
    /// index 0's documented BETA default — the whole dictionary).
    pub rights: u32,
    /// The BETA plaintext credential (the protected HLFS object is
    /// the later spelling of the same seam).
    pub cred: Option<&'a str>,
}

/// The facts lookup's result: the mode and the users' records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthVars<'a> {
    /// The logon policy (the closed dictionary's world).
    pub mode: Mode,
    /// The users' records: none in the `setup` world, else at least
    /// one (the walk's default fills index 0 when no facts name any).
    pub users: [Option<UserSpec<'a>>; USERS_MAX],
    pub users_count: usize,
}

impl<'a> AuthVars<'a> {
    /// The records as the store constructor's slice.
    pub fn specs(&self) -> [Option<&UserSpec<'a>>; USERS_MAX] {
        let mut out: [Option<&UserSpec<'a>>; USERS_MAX] = [None; USERS_MAX];
        for (at, spec) in self.users.iter().take(self.users_count).enumerate() {
            out[at] = spec.as_ref();
        }
        out
    }
}

/// Builds the fact name `auth.user.<i>.<suffix>` into a stack buffer
/// (the loader's FNV-1a lookup takes `&str` — the names are built, not
/// allocated; `USERS_MAX` < 10 keeps the buffer's math trivial).
fn user_fact<'b>(buf: &'b mut [u8; 24], index: usize, suffix: &[u8]) -> &'b str {
    let mut at = 0;
    for byte in VAR_USERS.as_bytes() {
        buf[at] = *byte;
        at += 1;
    }
    buf[at] = b'.';
    at += 1;
    buf[at] = b'0' + index as u8;
    at += 1;
    buf[at] = b'.';
    at += 1;
    for byte in suffix {
        buf[at] = *byte;
        at += 1;
    }
    // The construction only writes ASCII — the unwrap cannot fire.
    core::str::from_utf8(&buf[..at]).unwrap_or(VAR_USERS)
}

/// One user record's facts: the name is required, everything else
/// falls to the documented defaults (uid/gid 1000+index; the mask —
/// index 0's whole dictionary, later indexes' zero; the credential —
/// absent).
fn user_at<'a>(
    window: &'a VarWindow<'a>,
    index: usize,
) -> Result<Option<UserSpec<'a>>, VarError> {
    let mut buf = [0u8; 24];
    let name = match window.str_var(boot_protocol::var_id(user_fact(&mut buf, index, b"name"))) {
        Err(VarError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
        Ok(name) => name,
    };
    let uid = match window.u64_var(boot_protocol::var_id(user_fact(&mut buf, index, b"uid"))) {
        Err(VarError::NotFound) => (DEFAULT_USER_UID as u64 + index as u64) as u32,
        Err(e) => return Err(e),
        Ok(v) => v as u32,
    };
    let gid = match window.u64_var(boot_protocol::var_id(user_fact(&mut buf, index, b"gid"))) {
        Err(VarError::NotFound) => (DEFAULT_USER_GID as u64 + index as u64) as u32,
        Err(e) => return Err(e),
        Ok(v) => v as u32,
    };
    let rights = match window.u64_var(boot_protocol::var_id(user_fact(&mut buf, index, b"rights")))
    {
        // Fail-closed: an undeclared mask is no rights — except
        // index 0's documented BETA default (the whole dictionary:
        // the machine's first user is its owner until the facts say
        // otherwise).
        Err(VarError::NotFound) if index == 0 => AUTH_RIGHTS_ALL as u64,
        Err(VarError::NotFound) => 0,
        Err(e) => return Err(e),
        // Masked to the projection's 32-bit word (a wider fact is
        // clamped, not refused — the mask is data, not authority).
        Ok(v) => v & 0xFFFF_FFFF,
    };
    let cred = match window.str_var(boot_protocol::var_id(user_fact(&mut buf, index, b"cred"))) {
        Err(VarError::NotFound) => None,
        Err(e) => return Err(e),
        Ok(cred) => Some(cred),
    };
    Ok(Some(UserSpec { name, uid, gid, rights: rights as u32, cred }))
}

/// The facts lookup: the mode and the users' records, as one
/// validated set. Missing `auth.mode` defaults to `auto` (the BETA
/// shape is the shipped behavior); an unknown mode name is a refusal.
/// The users' walk stops at the first absent name and yields at least
/// one record (the default fills index 0), but for `setup`: there the
/// first account is made at the screen, and a named one is a refusal.
pub fn auth_vars<'a>(window: &'a VarWindow<'a>) -> Result<AuthVars<'a>, VarError> {
    let word = match window.str_var(boot_protocol::var_id(VAR_MODE)) {
        Err(VarError::NotFound) => None,
        Err(e) => return Err(e),
        Ok(name) => Some(name),
    };
    let mode = match word {
        // Absent: the BETA default.
        None => Mode::Auto,
        // The closed dictionary: an unknown world is a refusal (the
        // timer's `timer.backend` discipline).
        Some(name) => Mode::from_name(name).ok_or(VarError::NotFound)?,
    };
    let setup = word == Some(MODE_SETUP);
    let mut users: [Option<UserSpec<'a>>; USERS_MAX] = [None; USERS_MAX];
    let mut count = 0usize;
    for index in 0..USERS_MAX {
        match user_at(window, index)? {
            None => break,
            Some(spec) => {
                users[index] = Some(spec);
                count += 1;
            }
        }
    }
    if setup && count != 0 {
        return Err(VarError::NotFound);
    }
    if count == 0 && !setup {
        // No facts name any user: the documented default record.
        users[0] = Some(UserSpec {
            name: DEFAULT_USER_NAME,
            uid: DEFAULT_USER_UID,
            gid: DEFAULT_USER_GID,
            rights: AUTH_RIGHTS_ALL as u32,
            cred: None,
        });
        count = 1;
    }
    Ok(AuthVars { mode, users, users_count: count })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use authabi::VAR_MODE;
    use std::vec::Vec;

    /// Builds one module-form VarTable: header (offset-form pointers),
    /// entries and strings (the timer's reader test's builder — the
    /// same frozen entry shape).
    fn window_of(vars: &[(u64, u64, Option<u64>, Option<&str>)]) -> Vec<u8> {
        let count = vars.len() as u64;
        let entries_off = 40usize;
        let strings_off = entries_off + vars.len() * 40;
        let mut strings: Vec<u8> = Vec::new();
        let mut entries: Vec<u8> = Vec::new();
        for &(id, kind, u64v, strv) in vars {
            entries.extend_from_slice(&id.to_le_bytes());
            entries.extend_from_slice(&kind.to_le_bytes());
            match (u64v, strv) {
                (Some(v), _) => {
                    entries.extend_from_slice(&v.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                }
                (None, Some(s)) => {
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&strings.len().to_le_bytes());
                    strings.extend_from_slice(s.as_bytes());
                    strings.push(0);
                    entries.extend_from_slice(&(s.len() as u64).to_le_bytes());
                }
                _ => {
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                }
            }
        }
        let mut out = Vec::new();
        out.extend_from_slice(&boot_protocol::VAR_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&(entries_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u64).to_le_bytes());
        out.extend_from_slice(&entries);
        out.extend_from_slice(&strings);
        out
    }

    fn user_fact_id(index: usize, suffix: &str) -> u64 {
        let mut buf = [0u8; 24];
        boot_protocol::var_id(user_fact(&mut buf, index, suffix.as_bytes()))
    }

    #[test]
    fn the_facts_read_out_of_the_window() {
        let window = window_of(&[
            (boot_protocol::var_id(VAR_MODE), boot_protocol::VAR_KIND_STRING, None, Some("logon")),
            (
                user_fact_id(0, "name"),
                boot_protocol::VAR_KIND_STRING,
                None,
                Some("sergey"),
            ),
            (user_fact_id(0, "uid"), boot_protocol::VAR_KIND_U64, Some(1000), None),
            (user_fact_id(0, "gid"), boot_protocol::VAR_KIND_U64, Some(1000), None),
            (user_fact_id(0, "rights"), boot_protocol::VAR_KIND_U64, Some(0b101), None),
            (
                user_fact_id(1, "name"),
                boot_protocol::VAR_KIND_STRING,
                None,
                Some("guest"),
            ),
            (user_fact_id(1, "rights"), boot_protocol::VAR_KIND_U64, Some(1), None),
        ]);
        let w = VarWindow::open(&window).unwrap();
        let facts = auth_vars(&w).unwrap();
        assert_eq!(facts.mode, Mode::Logon);
        assert_eq!(facts.users_count, 2);
        assert_eq!(
            facts.users[0],
            Some(UserSpec { name: "sergey", uid: 1000, gid: 1000, rights: 0b101, cred: None })
        );
        // User 1 named without uid/gid: the defaults fall by index.
        assert_eq!(
            facts.users[1],
            Some(UserSpec { name: "guest", uid: 1001, gid: 1001, rights: 1, cred: None })
        );
    }

    #[test]
    fn the_default_record_fills_the_absent_facts() {
        // An empty window: auto mode, one credential-less `user`
        // record with the whole-dictionary rights — the documented
        // BETA owner.
        let empty = window_of(&[]);
        let w = VarWindow::open(&empty).unwrap();
        let facts = auth_vars(&w).unwrap();
        assert_eq!(facts.mode, Mode::Auto);
        assert_eq!(facts.users_count, 1);
        assert_eq!(
            facts.users[0],
            Some(UserSpec {
                name: authabi::DEFAULT_USER_NAME,
                uid: authabi::DEFAULT_USER_UID,
                gid: authabi::DEFAULT_USER_GID,
                rights: authabi::AUTH_RIGHTS_ALL as u32,
                cred: None,
            })
        );
    }

    #[test]
    fn an_undeclared_mask_is_no_rights_not_all_rights() {
        // A later user named without a rights fact: zero bits —
        // fail-closed, never the whole dictionary.
        let window = window_of(&[
            (user_fact_id(0, "name"), boot_protocol::VAR_KIND_STRING, None, Some("sergey")),
            (user_fact_id(1, "name"), boot_protocol::VAR_KIND_STRING, None, Some("guest")),
        ]);
        let w = VarWindow::open(&window).unwrap();
        let facts = auth_vars(&w).unwrap();
        assert_eq!(facts.users_count, 2);
        // User 0 named without rights: the BETA owner's default.
        assert_eq!(facts.users[0].as_ref().unwrap().rights, authabi::AUTH_RIGHTS_ALL as u32);
        // User 1 named without rights: zero bits.
        assert_eq!(facts.users[1].as_ref().unwrap().rights, 0);
    }

    #[test]
    fn a_credential_fact_rides_the_record() {
        let window = window_of(&[
            (user_fact_id(0, "name"), boot_protocol::VAR_KIND_STRING, None, Some("sergey")),
            (user_fact_id(0, "cred"), boot_protocol::VAR_KIND_STRING, None, Some("s3cret")),
        ]);
        let w = VarWindow::open(&window).unwrap();
        let facts = auth_vars(&w).unwrap();
        assert_eq!(facts.users[0].as_ref().unwrap().cred, Some("s3cret"));
    }

    #[test]
    fn the_walk_stops_at_the_first_absent_name() {
        // User 1 named, user 2 named, user 0 absent: the walk stops
        // at index 0 — user 1's facts are never read (the indices
        // are contiguous by construction).
        let window = window_of(&[
            (user_fact_id(1, "name"), boot_protocol::VAR_KIND_STRING, None, Some("x")),
        ]);
        let w = VarWindow::open(&window).unwrap();
        let facts = auth_vars(&w).unwrap();
        assert_eq!(facts.users_count, 1, "the default record, not user 1");
        assert_eq!(facts.users[0].as_ref().unwrap().name, authabi::DEFAULT_USER_NAME);
    }

    #[test]
    fn setup_names_nobody() {
        let word = (boot_protocol::var_id(VAR_MODE), boot_protocol::VAR_KIND_STRING, None, Some("setup"));
        let window = window_of(&[word]);
        let w = VarWindow::open(&window).unwrap();
        let facts = auth_vars(&w).unwrap();
        assert_eq!((facts.mode, facts.users_count), (Mode::Logon, 0));
        assert_eq!(facts.users[0], None, "no default owner without a password");
        // An account in the facts would be there before the owner.
        let window = window_of(&[
            word,
            (user_fact_id(0, "name"), boot_protocol::VAR_KIND_STRING, None, Some("sergey")),
        ]);
        assert!(auth_vars(&VarWindow::open(&window).unwrap()).is_err());
    }

    #[test]
    fn an_unknown_mode_refuses() {
        let window = window_of(&[
            (boot_protocol::var_id(VAR_MODE), boot_protocol::VAR_KIND_STRING, None, Some("kerberos")),
        ]);
        let w = VarWindow::open(&window).unwrap();
        assert!(auth_vars(&w).is_err(), "the closed dictionary refuses, never guesses");
    }
}

// ---------------------------------------------------------------------------
// The remote-source facts (AUTH-REMOTE-DESIGN §4's `auth.source` —
// the composition's gate picker, iter5's round)
// ---------------------------------------------------------------------------

/// The remote half of the `auth.*` facts: the source the composition
/// wires a gate for, plus the addresses and keys the remote gates
/// need. Defaults are the documented words (the port 8899, the absent
/// source = `Local` — no surprise); the Kerberos facts are mandatory
/// when the source names a KDC world (a wrong shape refuses, never a
/// half-wired remote).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteFacts {
    /// The logon authority's source (the closed dictionary's word).
    pub source: Source,
    /// The AUTHR server's packed IPv4 (0 when the fact is absent — the
    /// AUTHR composition refuses at wiring, not here).
    pub authr_ip: u64,
    /// The AUTHR server's port (8899 when absent).
    pub authr_port: u64,
    /// The KDC's packed IPv4 (0 when absent).
    pub kdc_ip: u64,
    /// The Kerberos realm (copied out of the window — the facts own
    /// their bytes; `realm_len` of [`REALM_MAX`]'s budget, empty when
    /// the fact is absent).
    pub realm: [u8; REALM_MAX],
    /// The realm's length (`0` when the fact is absent).
    pub realm_len: usize,
    /// The host principal's long-term key (32 bytes; zeros when the
    /// source is local/authr).
    pub hostkey: [u8; HOSTKEY_BYTES],
    /// The AUTHR server's ML-KEM-768 ek (the `auth.pqek` fact —
    /// 2368 hex characters; `None` when the fact is absent: the
    /// AUTHR walk stays classical, the honest no-PQ degrade).
    pub pqek: Option<[u8; PQEK_BYTES]>,
}

impl RemoteFacts {
    /// The realm as a `&str` (empty when absent — the window's bytes
    /// are the loader's own ASCII, and a lying encoding reads as the
    /// empty word, never a panic).
    pub fn realm_str(&self) -> &str {
        core::str::from_utf8(&self.realm[..self.realm_len]).unwrap_or("")
    }

    /// The absent-window world's own answer: the local source, every
    /// address absent, the documented default (the composition's
    /// `NoWindow` path — the same word `remote_facts` gives an empty
    /// table).
    pub const fn local_default() -> Self {
        Self {
            source: Source::Local,
            authr_ip: 0,
            authr_port: AUTHR_PORT_DEFAULT,
            kdc_ip: 0,
            realm: [0u8; REALM_MAX],
            realm_len: 0,
            hostkey: [0u8; HOSTKEY_BYTES],
            pqek: None,
        }
    }
}

/// The server-side PQ seed out of the same window (`auth.pqseed`,
/// 128 hex characters = 64 bytes): `Ok(None)` — the fact is absent
/// (the classical server, the honest degrade); `Err` — the fact lies
/// about its shape (a half-wired PQ server is a wiring lie — the
/// reader refuses at the facts' own door, never boots a keyless
/// PQ wing).
pub fn pq_seed(window: &VarWindow<'_>) -> Result<Option<[u8; PQSEED_BYTES]>, RemoteError> {
    let hex = match window.str_var(boot_protocol::var_id(VAR_PQSEED)) {
        Err(VarError::NotFound) => return Ok(None),
        Err(_) => return Err(RemoteError::Missing),
        Ok(s) => s,
    };
    if hex.len() != PQSEED_HEX_LEN {
        return Err(RemoteError::BadHostkey);
    }
    let bytes = hex.as_bytes();
    let mut seed = [0u8; PQSEED_BYTES];
    for i in 0..PQSEED_BYTES {
        let Some(byte) = hex_pair(bytes[2 * i], bytes[2 * i + 1]) else {
            return Err(RemoteError::BadHostkey);
        };
        seed[i] = byte;
    }
    Ok(Some(seed))
}

/// Why the remote facts refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteError {
    /// The closed dictionary refused — an unknown `auth.source` word
    /// (the loader and the server disagreeing).
    Dictionary,
    /// A mandatory Kerberos fact is absent (`auth.kdc_ip`,
    /// `auth.realm` or `auth.hostkey` under a kerberos source).
    Missing,
    /// The hostkey fact is not 64 hex characters (the shape lies).
    BadHostkey,
}

/// Decodes one hex byte pair; `None` — not hex.
fn hex_pair(a: u8, b: u8) -> Option<u8> {
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    Some((nib(a)? << 4) | nib(b)?)
}

/// The remote facts out of the same window: the source's dictionary,
/// the AUTHR address defaults, and the Kerberos triple — mandatory
/// under the KDC sources (the half-wired remote is a wiring lie, so
/// the reader refuses it here, at the facts' own door).
pub fn remote_facts(window: &VarWindow<'_>) -> Result<RemoteFacts, RemoteError> {
    let source = match window.str_var(boot_protocol::var_id(VAR_SOURCE)) {
        // Absent: today's world — the local store, no surprise.
        Err(VarError::NotFound) => Source::Local,
        Err(_) => return Err(RemoteError::Dictionary),
        Ok(word) => Source::from_name(word).ok_or(RemoteError::Dictionary)?,
    };
    let u64_of = |name: &str| -> Result<u64, RemoteError> {
        match window.u64_var(boot_protocol::var_id(name)) {
            Err(VarError::NotFound) => Ok(0),
            Err(_) => Err(RemoteError::Missing),
            Ok(v) => Ok(v),
        }
    };
    let authr_port = match window.u64_var(boot_protocol::var_id(VAR_AUTHR_PORT)) {
        Err(VarError::NotFound) => AUTHR_PORT_DEFAULT,
        Err(_) => return Err(RemoteError::Missing),
        Ok(v) if v != 0 && v <= 0xFFFF => v,
        // A port outside the wire's own range is a lying fact.
        _ => return Err(RemoteError::Missing),
    };
    let authr_ip = u64_of(VAR_AUTHR_IP)?;
    let kdc_ip = u64_of(VAR_KDC_IP)?;
    let realm = match window.str_var(boot_protocol::var_id(VAR_REALM)) {
        Err(VarError::NotFound) => "",
        Err(_) => return Err(RemoteError::Missing),
        Ok(r) => r,
    };
    // The realm is copied into the facts' own budget: a realm past
    // `REALM_MAX` bytes cannot ride the DER codec's own structures
    // either — the shape refuses here, at the facts' door.
    if realm.len() > REALM_MAX {
        return Err(RemoteError::Missing);
    }
    let mut realm_buf = [0u8; REALM_MAX];
    realm_buf[..realm.len()].copy_from_slice(realm.as_bytes());
    let hostkey_hex = match window.str_var(boot_protocol::var_id(VAR_HOSTKEY)) {
        Err(VarError::NotFound) => "",
        Err(_) => return Err(RemoteError::Missing),
        Ok(k) => k,
    };
    let mut hostkey = [0u8; HOSTKEY_BYTES];
    if source == Source::Kerberos || source == Source::KerberosLocal {
        // The KDC worlds demand the whole triple (the address, the
        // realm and the host key — a half-wired KDC gate is the
        // wiring lie the composition refuses at boot).
        if kdc_ip == 0 || realm.is_empty() {
            return Err(RemoteError::Missing);
        }
        // An absent hostkey is a missing mandatory fact; a present
        // one that lies about its shape is the shape's own refusal.
        if hostkey_hex.is_empty() {
            return Err(RemoteError::Missing);
        }
        if hostkey_hex.len() != HOSTKEY_HEX_LEN {
            return Err(RemoteError::BadHostkey);
        }
        let bytes = hostkey_hex.as_bytes();
        for i in 0..HOSTKEY_BYTES {
            let Some(byte) = hex_pair(bytes[2 * i], bytes[2 * i + 1]) else {
                return Err(RemoteError::BadHostkey);
            };
            hostkey[i] = byte;
        }
    }
    // The PQ ek: absent (or lying about its shape) — `None`, the
    // classical walk (the fact is an upgrade, never a mandatory
    // half-wiring: only the KDC triple refuses).
    let pqek = match window.str_var(boot_protocol::var_id(VAR_PQEK)) {
        Err(VarError::NotFound) => None,
        Err(_) => None,
        Ok(hex) => decode_pqek(hex),
    };
    Ok(RemoteFacts {
        source,
        authr_ip,
        authr_port,
        kdc_ip,
        realm: realm_buf,
        realm_len: realm.len(),
        hostkey,
        pqek,
    })
}

/// Decodes the ek fact (a shape lie reads as absent — the degrade
/// never boots a half-armed PQ wing).
fn decode_pqek(hex: &str) -> Option<[u8; PQEK_BYTES]> {
    if hex.len() != PQEK_HEX_LEN {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut ek = [0u8; PQEK_BYTES];
    for i in 0..PQEK_BYTES {
        ek[i] = hex_pair(bytes[2 * i], bytes[2 * i + 1])?;
    }
    Some(ek)
}

/// The remote facts' host tests (the same frozen-table builder the
/// users' facts tests share).
#[cfg(test)]
mod remote_tests {
    extern crate std;

    use super::*;
    use authabi::Source;
    use boot_protocol::vars::VarWindow;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    /// The frozen-table builder (the users' tests' own — the same
    /// 40-byte header and entry shape).
    fn window_of(vars: &[(u64, u64, Option<u64>, Option<&str>)]) -> Vec<u8> {
        let count = vars.len() as u64;
        let entries_off = 40usize;
        let strings_off = entries_off + vars.len() * 40;
        let mut strings: Vec<u8> = Vec::new();
        let mut entries: Vec<u8> = Vec::new();
        for &(id, kind, u64v, strv) in vars {
            entries.extend_from_slice(&id.to_le_bytes());
            entries.extend_from_slice(&kind.to_le_bytes());
            match (u64v, strv) {
                (Some(v), _) => {
                    entries.extend_from_slice(&v.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                }
                (None, Some(s)) => {
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&strings.len().to_le_bytes());
                    strings.extend_from_slice(s.as_bytes());
                    strings.push(0);
                    entries.extend_from_slice(&(s.len() as u64).to_le_bytes());
                }
                _ => {
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                }
            }
        }
        let mut out = Vec::new();
        out.extend_from_slice(&boot_protocol::VAR_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&(entries_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u64).to_le_bytes());
        out.extend_from_slice(&entries);
        out.extend_from_slice(&strings);
        out
    }

    const KDC_IP: u64 = 0x0200_000A; // 10.0.0.2, packed
    const HOSTKEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn full_kerberos(source: &str) -> Vec<u8> {
        window_of(&[
            (boot_protocol::var_id(VAR_SOURCE), boot_protocol::VAR_KIND_STRING, None, Some(source)),
            (boot_protocol::var_id(VAR_KDC_IP), boot_protocol::VAR_KIND_U64, Some(KDC_IP), None),
            (
                boot_protocol::var_id(VAR_REALM),
                boot_protocol::VAR_KIND_STRING,
                None,
                Some("MIMOZA"),
            ),
            (
                boot_protocol::var_id(VAR_HOSTKEY),
                boot_protocol::VAR_KIND_STRING,
                None,
                Some(HOSTKEY),
            ),
        ])
    }

    #[test]
    fn the_pqek_fact_decodes_and_the_absent_word_degrades() {
        // A well-shaped ek: 2368 hex characters, decodes to its bytes.
        let good: String = (0..PQEK_BYTES).map(|i| format!("{:02x}", (i % 256) as u8)).collect();
        let w = window_of(&[
            (boot_protocol::var_id(VAR_SOURCE), boot_protocol::VAR_KIND_STRING, None, Some("authr")),
            (boot_protocol::var_id(VAR_PQEK), boot_protocol::VAR_KIND_STRING, None, Some(&good)),
        ]);
        let facts = remote_facts(&VarWindow::open(&w).unwrap()).unwrap();
        let ek = facts.pqek.expect("decodes");
        assert_eq!(ek[0], 0x00);
        assert_eq!(ek[1], 0x01);
        assert_eq!(ek[PQEK_BYTES - 1], ((PQEK_BYTES - 1) % 256) as u8);
        // An absent fact: the classical walk (`None`).
        let w2 = window_of(&[(
            boot_protocol::var_id(VAR_SOURCE),
            boot_protocol::VAR_KIND_STRING,
            None,
            Some("authr"),
        )]);
        assert!(
            remote_facts(&VarWindow::open(&w2).unwrap()).unwrap().pqek.is_none()
        );
        // A lying shape (too short): the degrade, never a half-wing.
        let w3 = window_of(&[(
            boot_protocol::var_id(VAR_PQEK),
            boot_protocol::VAR_KIND_STRING,
            None,
            Some("00"),
        )]);
        assert!(
            remote_facts(&VarWindow::open(&w3).unwrap()).unwrap().pqek.is_none()
        );
    }

    #[test]
    fn the_pqseed_fact_is_the_server_side_secret() {
        let seed_hex: String = (0..PQSEED_BYTES)
            .map(|i| format!("{:02x}", (i * 3) as u8))
            .collect();
        let w = window_of(&[(
            boot_protocol::var_id(VAR_PQSEED),
            boot_protocol::VAR_KIND_STRING,
            None,
            Some(&seed_hex),
        )]);
        let seed = pq_seed(&VarWindow::open(&w).unwrap()).unwrap().expect("decodes");
        assert_eq!(seed[0], 0);
        assert_eq!(seed[1], 3);
        assert_eq!(seed[PQSEED_BYTES - 1], ((PQSEED_BYTES - 1) * 3) as u8);
        // Absent: the classical server.
        let w2 = window_of(&[]);
        assert!(pq_seed(&VarWindow::open(&w2).unwrap()).unwrap().is_none());
        // A lying shape refuses (never a half-armed PQ server).
        let w3 = window_of(&[(
            boot_protocol::var_id(VAR_PQSEED),
            boot_protocol::VAR_KIND_STRING,
            None,
            Some("zz"),
        )]);
        assert!(matches!(
            pq_seed(&VarWindow::open(&w3).unwrap()),
            Err(RemoteError::BadHostkey)
        ));
    }

    #[test]
    fn an_absent_source_is_the_local_world() {
        // No `auth.source` at all: today's world, every default.
        let bytes = window_of(&[]);
        let w = VarWindow::open(&bytes).unwrap();
        let facts = remote_facts(&w).unwrap();
        assert_eq!(facts.source, Source::Local);
        assert_eq!(facts.authr_port, authabi::AUTHR_PORT_DEFAULT);
        assert_eq!(facts.authr_ip, 0);
        assert_eq!(facts.kdc_ip, 0);
        assert_eq!(facts.realm_str(), "");
        assert_eq!(facts.realm_len, 0);
        assert_eq!(facts.hostkey, [0u8; HOSTKEY_BYTES]);
    }

    #[test]
    fn the_authr_source_reads_its_address() {
        let bytes = window_of(&[
            (boot_protocol::var_id(VAR_SOURCE), boot_protocol::VAR_KIND_STRING, None, Some("authr")),
            (boot_protocol::var_id(VAR_AUTHR_IP), boot_protocol::VAR_KIND_U64, Some(KDC_IP), None),
            (boot_protocol::var_id(VAR_AUTHR_PORT), boot_protocol::VAR_KIND_U64, Some(9001), None),
        ]);
        let w = VarWindow::open(&bytes).unwrap();
        let facts = remote_facts(&w).unwrap();
        assert_eq!(facts.source, Source::Authr);
        assert_eq!((facts.authr_ip, facts.authr_port), (KDC_IP, 9001));
    }

    #[test]
    fn the_kerberos_sources_demand_the_whole_triple() {
        for source in ["kerberos", "kerberos+local"] {
            let bytes = full_kerberos(source);
            let w = VarWindow::open(&bytes).unwrap();
            let facts = remote_facts(&w).unwrap();
            assert_eq!(facts.source, Source::from_name(source).unwrap());
            assert_eq!(facts.kdc_ip, KDC_IP);
            assert_eq!(facts.realm_str(), "MIMOZA");
            assert_eq!(&facts.realm[..facts.realm_len], b"MIMOZA");
            // The hostkey's exact bytes — the hex round-trip.
            assert_eq!(facts.hostkey[0], 0x00);
            assert_eq!(facts.hostkey[1], 0x11);
            assert_eq!(facts.hostkey[15], 0xFF);
            assert_eq!(facts.hostkey[31], 0xFF);
        }
    }

    #[test]
    fn a_half_wired_kdc_refuses() {
        // No hostkey under a kerberos source: the shape refuses.
        let bytes = window_of(&[
            (boot_protocol::var_id(VAR_SOURCE), boot_protocol::VAR_KIND_STRING, None, Some("kerberos")),
            (boot_protocol::var_id(VAR_KDC_IP), boot_protocol::VAR_KIND_U64, Some(KDC_IP), None),
            (boot_protocol::var_id(VAR_REALM), boot_protocol::VAR_KIND_STRING, None, Some("MIMOZA")),
        ]);
        let w = VarWindow::open(&bytes).unwrap();
        assert_eq!(remote_facts(&w).unwrap_err(), RemoteError::Missing);
        // No realm, no address — the same refusal.
        let bytes = window_of(&[
            (boot_protocol::var_id(VAR_SOURCE), boot_protocol::VAR_KIND_STRING, None, Some("kerberos+local")),
        ]);
        let w = VarWindow::open(&bytes).unwrap();
        assert_eq!(remote_facts(&w).unwrap_err(), RemoteError::Missing);
    }

    #[test]
    fn a_lying_hostkey_shape_refuses() {
        for lying in ["short", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeefg"] {
            let bytes = window_of(&[
                (boot_protocol::var_id(VAR_SOURCE), boot_protocol::VAR_KIND_STRING, None, Some("kerberos")),
                (boot_protocol::var_id(VAR_KDC_IP), boot_protocol::VAR_KIND_U64, Some(KDC_IP), None),
                (boot_protocol::var_id(VAR_REALM), boot_protocol::VAR_KIND_STRING, None, Some("MIMOZA")),
                (boot_protocol::var_id(VAR_HOSTKEY), boot_protocol::VAR_KIND_STRING, None, Some(lying)),
            ]);
            let w = VarWindow::open(&bytes).unwrap();
            assert_eq!(remote_facts(&w).unwrap_err(), RemoteError::BadHostkey, "shape: {lying}");
        }
        // An overlong port fact refuses (a count is data, a port's
        // range is the wire's own rule).
        let bytes = window_of(&[
            (boot_protocol::var_id(VAR_AUTHR_PORT), boot_protocol::VAR_KIND_U64, Some(0x1_0000), None),
        ]);
        let w = VarWindow::open(&bytes).unwrap();
        assert_eq!(remote_facts(&w).unwrap_err(), RemoteError::Missing);
    }

    #[test]
    fn an_unknown_source_word_refuses() {
        let bytes = window_of(&[
            (boot_protocol::var_id(VAR_SOURCE), boot_protocol::VAR_KIND_STRING, None, Some("radius")),
        ]);
        let w = VarWindow::open(&bytes).unwrap();
        assert_eq!(remote_facts(&w).unwrap_err(), RemoteError::Dictionary);
        // The local words stay accepted.
        for word in ["local", "authr"] {
            let bytes = window_of(&[
                (boot_protocol::var_id(VAR_SOURCE), boot_protocol::VAR_KIND_STRING, None, Some(word)),
            ]);
            let w = VarWindow::open(&bytes).unwrap();
            assert!(remote_facts(&w).is_ok());
        }
    }
}

// ---------------------------------------------------------------------------
// The composition's config-window read (the boot bin's facts path)
// ---------------------------------------------------------------------------
//
// Host-compiled (this module is the host-only facts reader) and
// target-run: the boot bin maps the tranche's `ROLE_CONFIG` frame,
// reads the table and builds the store's record specs through this
// helper. A `Result` — the exit vocabulary is the composition root's
// (a window refusal is exit 1, the closed dictionary's an exit 2, a
// refused map exit 3), never a process kill buried in a library.

/// Why the config-window read refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactsError {
    /// The tranche carries no `ROLE_CONFIG` entry (the birthright
    /// contract's refusal).
    NoWindow,
    /// The read-only mapping refused (the kernel's code rides along).
    Map(u32),
    /// The window's own shape refused (truncated/version/layout).
    Window,
    /// The closed dictionary refused — an unknown mode word.
    Dictionary,
}

/// Where the config VarTable window maps (below the server's own
/// window arena, above the loader's fixed area).
pub const CONFIG_WINDOW: u64 = 0x0000_0002_1000_0000;

/// Reads the `auth.*` facts out of the tranche's `ROLE_CONFIG` frame:
/// map read-only, read the frozen table, build the fixed store, unmap
/// (the dev server's discipline). The store copies every borrowed
/// spec — the window's frames go away, the store stays.
pub fn store_from_config(
    tranche: &nomad::tranche::Tranche<'_>,
    as_cap: nomad::cap::CapHandle,
) -> Result<(Mode, Option<authcore::FixedStore>, alloc::vec::Vec<crate::userdb::Seed>), FactsError> {
    use nomad::cap::{CapKind, Rights};
    use nomad::SysResult;

    let Some(config) = tranche.first(nomad::tranche::ROLE_CONFIG) else {
        return Err(FactsError::NoWindow);
    };
    let pages = config.aux.max(1);
    if let SysResult::Err(c) = nomad::mem::mem_map(
        nomad::cap::CapHandle(config.handle as usize),
        CapKind::Ref,
        as_cap,
        CapKind::Ref,
        CONFIG_WINDOW as usize,
        Rights::READ,
    ) {
        return Err(FactsError::Map(c));
    }
    // SAFETY: the window covers exactly the granted frames (the
    // loader's table — the saturating size keeps a lying `aux` word
    // from driving the length); the read below stays inside it.
    let bytes: &'static [u8] = unsafe {
        core::slice::from_raw_parts(CONFIG_WINDOW as *const u8, pages.saturating_mul(4096) as usize)
    };
    // The closed dictionary's refusal — an unknown `auth.mode` word is
    // the loader and the server disagreeing; every other refusal is
    // the window's own shape.
    let shape_err = |e: VarError| match e {
        VarError::NotFound => FactsError::Dictionary,
        _ => FactsError::Window,
    };
    let window = VarWindow::open(bytes).map_err(shape_err)?;
    let facts = auth_vars(&window).map_err(shape_err)?;
    let mut recs: [authcore::RecSpec; USERS_MAX] = core::array::from_fn(|_| {
        authcore::RecSpec { name: b"", uid: 0, gid: 0, rights: 0, credential: None }
    });
    let mut recs_len = 0usize;
    let mut seeds = alloc::vec::Vec::new();
    for (at, spec) in facts.specs().iter().flatten().enumerate() {
        seeds.push(crate::userdb::Seed {
            name: spec.name.as_bytes().to_vec(),
            uid: spec.uid,
            gid: spec.gid,
            rights: spec.rights,
            credential: spec.cred.map(|c| c.as_bytes().to_vec()),
        });
        recs[at] = authcore::RecSpec {
            name: spec.name.as_bytes(),
            uid: spec.uid,
            gid: spec.gid,
            rights: spec.rights,
            credential: spec.cred.map(|c| c.as_bytes()),
        };
        recs_len += 1;
    }
    // The store copies the borrowed specs; a past-budget shape is the
    // window's own refusal. No record (`setup`): no store of the facts.
    let store = match recs_len {
        0 => None,
        n => Some(authcore::FixedStore::new(&recs[..n], 0).map_err(|_| FactsError::Window)?),
    };
    // The window goes away; the store stays.
    let _ = nomad::mem::mem_unmap_kind(
        as_cap,
        CapKind::Ref,
        CONFIG_WINDOW as usize,
        pages.saturating_mul(4096) as usize,
    );
    Ok((facts.mode, store, seeds))
}

/// Reads the remote-source facts out of the same `ROLE_CONFIG` frame
/// (the composition's own door: the source word picks the gate, the
/// addresses and the host key ride the same window the users' facts
/// do). The same exit vocabulary as [`store_from_config`] — the
/// dictionary's refusal is exit 2, the window's own shape is exit 1.
pub fn remote_from_config(
    tranche: &nomad::tranche::Tranche<'_>,
    as_cap: nomad::cap::CapHandle,
) -> Result<RemoteFacts, FactsError> {
    use nomad::cap::{CapKind, Rights};
    use nomad::SysResult;

    let Some(config) = tranche.first(nomad::tranche::ROLE_CONFIG) else {
        // No window at all: the absent-facts world — the local source,
        // every default (the reader's own documented answer, the same
        // word `auth_vars` gives the users' walk).
        return Ok(RemoteFacts {
            source: Source::Local,
            authr_ip: 0,
            authr_port: AUTHR_PORT_DEFAULT,
            kdc_ip: 0,
            realm: [0u8; REALM_MAX],
            realm_len: 0,
            hostkey: [0u8; HOSTKEY_BYTES],
            pqek: None,
        });
    };
    let pages = config.aux.max(1);
    if let SysResult::Err(c) = nomad::mem::mem_map(
        nomad::cap::CapHandle(config.handle as usize),
        CapKind::Ref,
        as_cap,
        CapKind::Ref,
        CONFIG_WINDOW as usize,
        Rights::READ,
    ) {
        return Err(FactsError::Map(c));
    }
    // SAFETY: the window covers exactly the granted frames (the
    // loader's table — the saturating size keeps a lying `aux` word
    // from driving the length); the read below stays inside it.
    let bytes: &[u8] = unsafe {
        core::slice::from_raw_parts(CONFIG_WINDOW as *const u8, pages.saturating_mul(4096) as usize)
    };
    let shape_err = |e: VarError| match e {
        VarError::NotFound => FactsError::Dictionary,
        _ => FactsError::Window,
    };
    let window = match VarWindow::open(bytes) {
        Ok(w) => w,
        Err(e) => return Err(shape_err(e)),
    };
    let facts = match remote_facts(&window) {
        Ok(f) => f,
        // The remote facts' own refusal vocabulary: the dictionary's
        // word (an unknown source) is the loader and the server
        // disagreeing — the same exit 2 as the mode's; a missing or
        // lying Kerberos shape is the window's own exit 1.
        Err(RemoteError::Dictionary) => return Err(FactsError::Dictionary),
        Err(_) => return Err(FactsError::Window),
    };
    let _ = nomad::mem::mem_unmap_kind(
        as_cap,
        CapKind::Ref,
        CONFIG_WINDOW as usize,
        pages.saturating_mul(4096) as usize,
    );
    Ok(facts)
}

