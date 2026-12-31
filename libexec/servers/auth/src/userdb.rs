//! The local user store (`users.db`) and the user plane's decisions
//! (include/proto/users.nidl). Host-tested: the file I/O, the clock and the
//! randomness are seams; the target wires them to srv-fs, the kernel
//! realtime clock and `SYS_RANDOM`.
//!
//! ## The file (NMUS v1)
//!
//! 512-byte blocks, every one closed by a CRC-32 in its last four
//! bytes, each rewritten in place (one block per change, never the
//! whole file):
//!
//! | block | contents |
//! |---|---|
//! | 0 | header: `NMUS`, version, slot count, policy, next uid |
//! | 1.. | one user slot each (all zero: free) |
//!
//! A user slot holds the PBKDF2-HMAC-SHA-384 hash (per-user 16-byte
//! salt, its own iteration count, an algorithm word for a later
//! argon2id), the account words and the presentation strings. A slot
//! whose CRC fails is kept out of service (never reused, never served)
//! and logged; the rest of the store keeps working.
//!
//! ## Before the store
//!
//! Until the root volume is mounted the store cannot be read: logons
//! answer from the boot facts (`auth.user.N.*`), the plane lists them
//! and refuses changes with `E_NO_STORE`. Every call retries the open;
//! the first open of a missing file creates it and copies the facts
//! users in (their plaintext credentials hashed on the way).

extern crate alloc;

use alloc::vec::Vec;

use authabi::users::{
    LogRecord, Settings, UserEdit, UserInfo, USERS_E_BAD_FIELD, USERS_E_DENIED, USERS_E_EXISTS,
    USERS_E_FULL, USERS_E_IO, USERS_E_LAST_ADMIN, USERS_E_LOCKED, USERS_E_MUST_CHANGE,
    USERS_E_NO_STORE, USERS_E_NO_USER, USERS_E_SAME_PASSWORD, USERS_E_WEAK_PASSWORD, USERS_EVENT_ADDED, USERS_EVENT_CHANGED,
    USERS_EVENT_REMOVED, USERS_EVENT_SESSIONS, USERS_EVENT_SETTINGS, USERS_EVENT_STORE, USERS_FIELD_AVATAR,
    USERS_FIELD_DISPLAY, USERS_FIELD_FLAGS, USERS_FIELD_GID, USERS_FIELD_KEYMAP,
    USERS_FIELD_LOCALE, USERS_FIELD_RIGHTS, USERS_FIELD_SESSION, USERS_FLAG_LOCKED,
    USERS_FLAG_LOCKED_OUT, USERS_FLAG_MUST_CHANGE, USERS_FLAG_NO_PASSWORD, USERS_NAME_MAX,
    USERS_LOG_ADDED, USERS_LOG_CHANGED, USERS_LOG_LOCKED_OUT, USERS_LOG_LOGOFF, USERS_LOG_LOGON,
    USERS_LOG_LOGON_FAILED, USERS_LOG_NOBODY, USERS_LOG_PASSWORD, USERS_LOG_PROOF_FAILED, USERS_LOG_REMOVED,
    USERS_LOG_SESSION_ENDED, USERS_LOG_SETTINGS, USERS_RIGHTS_DEFAULT, USERS_RIGHTS_SERVICES, USERS_RIGHT_USERS,
};
use authcore::{GateError, Projection};

use crate::audit::Audit;

/// The block size.
pub const BLOCK: usize = 512;
/// The header's magic.
pub const MAGIC: [u8; 4] = *b"NMUS";
/// The format version.
pub const VERSION: u32 = 1;
/// The most slots one store holds.
pub const SLOTS_MAX: usize = 1024;
/// No password (a facts user without a credential: the auto shape).
pub const ALGO_NONE: u32 = 0;
/// PBKDF2-HMAC-SHA-384, 16-byte salt, 48-byte hash.
pub const ALGO_PBKDF2_SHA384: u32 = 1;
/// The first uid USER_ADD picks on its own.
pub const FIRST_UID: u32 = 1000;
/// The longest password (the edit frame's field less its NUL).
pub const PASSWORD_MAX: usize = 63;

const ADMIN_FIELDS: u64 = USERS_FIELD_GID | USERS_FIELD_RIGHTS | USERS_FIELD_FLAGS;
const OWN_FIELDS: u64 = USERS_FIELD_DISPLAY
    | USERS_FIELD_AVATAR
    | USERS_FIELD_SESSION
    | USERS_FIELD_LOCALE
    | USERS_FIELD_KEYMAP;

// ---------------------------------------------------------------------------
// CRC-32 (IEEE)
// ---------------------------------------------------------------------------

/// CRC-32/ISO-HDLC over `bytes`.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn seal(block: &mut [u8; BLOCK]) {
    let crc = crc32(&block[..BLOCK - 4]);
    block[BLOCK - 4..].copy_from_slice(&crc.to_le_bytes());
}

fn sealed(block: &[u8]) -> bool {
    block.len() == BLOCK && crc32(&block[..BLOCK - 4]).to_le_bytes() == block[BLOCK - 4..]
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(w)
}

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

/// A NUL-padded field's bytes (up to the first NUL).
pub fn text(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

/// Copies `src` into a NUL-padded field (the caller checked the fit).
fn put(field: &mut [u8], src: &[u8]) {
    field.fill(0);
    field[..src.len()].copy_from_slice(src);
}

/// A user name: 1..=31 bytes of `[a-z0-9_-]`, a letter first.
pub fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() < 32
        && name[0].is_ascii_lowercase()
        && name.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A presentation string: UTF-8 with no control characters, shorter
/// than its field (a NUL must fit).
fn valid_text(field: &[u8]) -> bool {
    let t = text(field);
    t.len() < field.len()
        && match core::str::from_utf8(t) {
            Ok(s) => !s.chars().any(char::is_control),
            Err(_) => false,
        }
}

/// Whether the words of a change are well-formed: those `fields` names, or
/// all of a new account's (`None`).
pub fn proper_edit(edit: &UserEdit, fields: Option<u64>) -> bool {
    let named = |bit: u64| fields.is_none_or(|f| f & bit != 0);
    let name = text(&edit.name);
    let texts = [
        (USERS_FIELD_DISPLAY, &edit.display[..]),
        (USERS_FIELD_AVATAR, &edit.avatar[..]),
        (USERS_FIELD_SESSION, &edit.session[..]),
        (USERS_FIELD_LOCALE, &edit.locale[..]),
        (USERS_FIELD_KEYMAP, &edit.keymap[..]),
    ];
    let flags = USERS_FLAG_LOCKED | USERS_FLAG_MUST_CHANGE | USERS_FLAG_LOCKED_OUT | USERS_FLAG_NO_PASSWORD;
    texts.iter().all(|&(bit, field)| !named(bit) || valid_text(field))
        && match fields {
            None => valid_name(name) && name.len() <= USERS_NAME_MAX,
            Some(f) => {
                f & !(OWN_FIELDS | ADMIN_FIELDS) == 0 && (!named(USERS_FIELD_FLAGS) || edit.flags as u64 & !flags == 0)
            }
        }
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// The store's policy (the header's words).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub min_password: u32,
    pub lockout_attempts: u32,
    pub lockout_seconds: u32,
    pub hash_iterations: u32,
}

impl Policy {
    /// The factory policy.
    pub const DEFAULT: Policy =
        Policy { min_password: 8, lockout_attempts: 5, lockout_seconds: 60, hash_iterations: 10_000 };

    fn valid(&self) -> bool {
        (1..=PASSWORD_MAX as u32).contains(&self.min_password)
            && self.lockout_attempts <= 1000
            && self.lockout_seconds <= 86_400
            && (1000..=10_000_000).contains(&self.hash_iterations)
    }
}

/// One user slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    pub rights: u32,
    /// `USERS_FLAG_LOCKED | USERS_FLAG_MUST_CHANGE` (the lockout lives
    /// in `locked_until`).
    pub flags: u32,
    /// Failed proofs since the last success.
    pub failed: u32,
    /// Bumped on every change (the GUI's staleness word).
    pub generation: u32,
    pub last_logon: u64,
    /// Unix seconds the lockout lasts until (0: none).
    pub locked_until: u64,
    pub algo: u32,
    pub iterations: u32,
    pub salt: [u8; 16],
    pub hash: [u8; 48],
    pub name: [u8; 32],
    pub display: [u8; 64],
    pub avatar: [u8; 128],
    pub session: [u8; 16],
    pub locale: [u8; 16],
    pub keymap: [u8; 16],
}

impl User {
    fn blank(name: &[u8], uid: u32, gid: u32, rights: u32) -> User {
        let mut u = User {
            uid,
            gid,
            rights,
            flags: 0,
            failed: 0,
            generation: 1,
            last_logon: 0,
            locked_until: 0,
            algo: ALGO_NONE,
            iterations: 0,
            salt: [0; 16],
            hash: [0; 48],
            name: [0; 32],
            display: [0; 64],
            avatar: [0; 128],
            session: [0; 16],
            locale: [0; 16],
            keymap: [0; 16],
        };
        put(&mut u.name, name);
        put(&mut u.session, b"desktop");
        u
    }

    pub fn name(&self) -> &[u8] {
        text(&self.name)
    }

    fn is_admin(&self) -> bool {
        self.rights as u64 & USERS_RIGHT_USERS != 0 && self.flags as u64 & USERS_FLAG_LOCKED == 0
    }

    fn encode(&self) -> [u8; BLOCK] {
        let mut b = [0u8; BLOCK];
        b[0..4].copy_from_slice(&1u32.to_le_bytes()); // in use
        for (at, w) in [
            (4, self.uid),
            (8, self.gid),
            (12, self.rights),
            (16, self.flags),
            (20, self.failed),
            (24, self.generation),
            (48, self.algo),
            (52, self.iterations),
        ] {
            b[at..at + 4].copy_from_slice(&w.to_le_bytes());
        }
        b[32..40].copy_from_slice(&self.last_logon.to_le_bytes());
        b[40..48].copy_from_slice(&self.locked_until.to_le_bytes());
        b[56..72].copy_from_slice(&self.salt);
        b[72..120].copy_from_slice(&self.hash);
        b[120..152].copy_from_slice(&self.name);
        b[152..216].copy_from_slice(&self.display);
        b[216..344].copy_from_slice(&self.avatar);
        b[344..360].copy_from_slice(&self.session);
        b[360..376].copy_from_slice(&self.locale);
        b[376..392].copy_from_slice(&self.keymap);
        seal(&mut b);
        b
    }

    fn decode(b: &[u8]) -> Slot {
        if b.iter().all(|&x| x == 0) {
            return Slot::Free;
        }
        if !sealed(b) || u32_at(b, 0) != 1 {
            return Slot::Damaged;
        }
        let mut u = User::blank(b"", 0, 0, 0);
        u.uid = u32_at(b, 4);
        u.gid = u32_at(b, 8);
        u.rights = u32_at(b, 12);
        u.flags = u32_at(b, 16);
        u.failed = u32_at(b, 20);
        u.generation = u32_at(b, 24);
        u.last_logon = u64_at(b, 32);
        u.locked_until = u64_at(b, 40);
        u.algo = u32_at(b, 48);
        u.iterations = u32_at(b, 52);
        u.salt.copy_from_slice(&b[56..72]);
        u.hash.copy_from_slice(&b[72..120]);
        u.name.copy_from_slice(&b[120..152]);
        u.display.copy_from_slice(&b[152..216]);
        u.avatar.copy_from_slice(&b[216..344]);
        u.session.copy_from_slice(&b[344..360]);
        u.locale.copy_from_slice(&b[360..376]);
        u.keymap.copy_from_slice(&b[376..392]);
        if !valid_name(u.name()) {
            return Slot::Damaged;
        }
        Slot::Used(u)
    }

    /// The public view (no hash, no failure count).
    pub fn info(&self, now: u64) -> UserInfo {
        let mut flags = self.flags as u64 & (USERS_FLAG_LOCKED | USERS_FLAG_MUST_CHANGE);
        if self.locked_until > now {
            flags |= USERS_FLAG_LOCKED_OUT;
        }
        if self.algo == ALGO_NONE {
            flags |= USERS_FLAG_NO_PASSWORD;
        }
        UserInfo {
            uid: self.uid,
            gid: self.gid,
            rights: effective_rights(self.rights),
            flags: flags as u32,
            last_logon: self.last_logon,
            name: self.name,
            display: self.display,
            avatar: self.avatar,
            session: self.session,
            locale: self.locale,
            keymap: self.keymap,
        }
    }

    fn projection(&self) -> Projection {
        Projection { uid: self.uid, gid: self.gid, rights: effective_rights(self.rights) }
    }
}

/// The rights word as everyone sees it: an account without a service
/// bit holds the default ones (`usr add` stored 0 before the bits were
/// enforced).
fn effective_rights(rights: u32) -> u32 {
    if rights as u64 & USERS_RIGHTS_SERVICES == 0 {
        rights | USERS_RIGHTS_DEFAULT as u32
    } else {
        rights
    }
}

/// One slot of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Free,
    Used(User),
    /// A CRC failure: out of service, never reused.
    Damaged,
}

/// The parsed store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Db {
    pub policy: Policy,
    pub next_uid: u32,
    pub slots: Vec<Slot>,
}

/// Why a store did not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbError {
    /// Not an NMUS file, an unknown version, or a header CRC failure.
    Header,
}

impl Db {
    fn new() -> Db {
        Db { policy: Policy::DEFAULT, next_uid: FIRST_UID, slots: Vec::new() }
    }

    /// Parses a whole file.
    pub fn parse(bytes: &[u8]) -> Result<Db, DbError> {
        if bytes.len() < BLOCK || !sealed(&bytes[..BLOCK]) || bytes[..4] != MAGIC {
            return Err(DbError::Header);
        }
        let h = &bytes[..BLOCK];
        if u32_at(h, 4) != VERSION {
            return Err(DbError::Header);
        }
        let count = (u32_at(h, 8) as usize).min(SLOTS_MAX);
        let policy = Policy {
            min_password: u32_at(h, 12),
            lockout_attempts: u32_at(h, 16),
            lockout_seconds: u32_at(h, 20),
            hash_iterations: u32_at(h, 24),
        };
        let policy = if policy.valid() { policy } else { Policy::DEFAULT };
        let mut slots = Vec::with_capacity(count);
        for i in 0..count {
            let at = BLOCK * (1 + i);
            // A short tail (a torn append) reads as free slots.
            slots.push(match bytes.get(at..at + BLOCK) {
                Some(b) => User::decode(b),
                None => Slot::Free,
            });
        }
        Ok(Db { policy, next_uid: u32_at(h, 28).max(FIRST_UID), slots })
    }

    fn header(&self) -> [u8; BLOCK] {
        let mut b = [0u8; BLOCK];
        b[..4].copy_from_slice(&MAGIC);
        for (at, w) in [
            (4, VERSION),
            (8, self.slots.len() as u32),
            (12, self.policy.min_password),
            (16, self.policy.lockout_attempts),
            (20, self.policy.lockout_seconds),
            (24, self.policy.hash_iterations),
            (28, self.next_uid),
        ] {
            b[at..at + 4].copy_from_slice(&w.to_le_bytes());
        }
        seal(&mut b);
        b
    }

    fn users(&self) -> impl Iterator<Item = (usize, &User)> {
        self.slots.iter().enumerate().filter_map(|(i, s)| match s {
            Slot::Used(u) => Some((i, u)),
            _ => None,
        })
    }

    fn by_name(&self, name: &[u8]) -> Option<usize> {
        self.users().find(|(_, u)| u.name() == name).map(|(i, _)| i)
    }

    fn by_uid(&self, uid: u64) -> Option<usize> {
        self.users().find(|(_, u)| u.uid as u64 == uid).map(|(i, _)| i)
    }

    fn user(&self, slot: usize) -> &User {
        match &self.slots[slot] {
            Slot::Used(u) => u,
            _ => unreachable!("a looked-up slot is used"),
        }
    }

    fn user_mut(&mut self, slot: usize) -> &mut User {
        match &mut self.slots[slot] {
            Slot::Used(u) => u,
            _ => unreachable!("a looked-up slot is used"),
        }
    }

    fn admins(&self) -> usize {
        self.users().filter(|(_, u)| u.is_admin()).count()
    }
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/// PBKDF2-HMAC-SHA-384.
pub fn hash_password(password: &[u8], salt: &[u8; 16], iterations: u32) -> [u8; 48] {
    let mut out = [0u8; 48];
    let _ = pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha384>>(password, salt, iterations, &mut out);
    out
}

fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn verify(user: &User, password: Option<&[u8]>) -> bool {
    match (user.algo, password) {
        (ALGO_NONE, None) => true,
        (ALGO_PBKDF2_SHA384, Some(p)) => equal(&hash_password(p, &user.salt, user.iterations), &user.hash),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// The seams
// ---------------------------------------------------------------------------

/// The store's file.
pub trait StoreIo {
    /// The whole file: `Ok(None)` when it did not exist and has just
    /// been created empty; `Err` when there is no writable store (yet).
    fn load(&mut self) -> Result<Option<Vec<u8>>, ()>;
    /// Writes `bytes` at `offset` (growing the file as needed).
    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ()>;
    /// Makes the writes durable.
    fn sync(&mut self) -> Result<(), ()>;
    /// The account log's file, whole (empty when there was none).
    fn load_log(&mut self) -> Result<Vec<u8>, ()> {
        Err(())
    }
    /// Writes `bytes` at `offset` of the log's file, durably.
    fn write_log(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ()> {
        let _ = (offset, bytes);
        Err(())
    }
}

/// A boot-facts user (the store's seed and the fallback before it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    pub name: Vec<u8>,
    pub uid: u32,
    pub gid: u32,
    pub rights: u32,
    pub credential: Option<Vec<u8>>,
}

/// The world outside: the clock (Unix seconds) and fresh bytes.
#[derive(Clone, Copy)]
pub struct Env {
    pub now: fn() -> u64,
    pub uptime: fn() -> u64,
    pub random: fn(&mut [u8]),
}

// ---------------------------------------------------------------------------
// The plane
// ---------------------------------------------------------------------------

/// Who presents a proof. Their failures are counted apart: a program
/// that guesses must not lock the person out of the console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    /// A login screen or a system server: the account's own lockout.
    System,
    /// A program (SRV.Exec's `au` badge), by its pid.
    App(u32),
}

/// Failures presented by programs against one account. In memory only:
/// no program restarts the server.
struct AppFailures {
    uid: u32,
    failed: u32,
    until: u64,
}

/// What a change of an account means for its open sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionChange {
    /// Every session of the user.
    End { uid: u32 },
    /// The one session.
    EndOne { id: u64 },
    Update { uid: u32, gid: u32, rights: u32 },
}

/// The user plane: the store (once it opens), the facts before it,
/// the change events waiting for the watchers.
pub struct Plane<I: StoreIo> {
    io: I,
    env: Env,
    seeds: Vec<Seed>,
    db: Option<Db>,
    /// Remote sources (AUTHR, Kerberos) own the accounts: the plane
    /// lists the local store but changes nothing.
    read_only: bool,
    /// Events produced by the last operations (kind, uid), drained by
    /// the server loop to the watchers.
    pub events: Vec<(u64, u64)>,
    /// What the last operations mean for open sessions, drained by the
    /// server loop.
    pub session_changes: Vec<SessionChange>,
    caller: Caller,
    app_failures: Vec<AppFailures>,
    log: Audit,
    /// The policy a freshly created store starts with.
    pub seed_policy: Policy,
    /// Optional precomputed PBKDF2-SHA384 result `(salt, iterations, hash)`
    /// computed off the main loop by the hashing worker for the next
    /// `prove_slot` call.
    precomputed: Option<([u8; 16], u32, [u8; 48])>,
}

/// A store-level failure, as a plane status.
fn io_err(_: ()) -> u64 {
    USERS_E_IO
}

impl<I: StoreIo> Plane<I> {
    pub fn new(io: I, env: Env, seeds: Vec<Seed>, read_only: bool) -> Self {
        Plane {
            io,
            env,
            seeds,
            db: None,
            read_only,
            events: Vec::new(),
            session_changes: Vec::new(),
            caller: Caller::System,
            app_failures: Vec::new(),
            log: Audit::default(),
            seed_policy: Policy::DEFAULT,
            precomputed: None,
        }
    }

    pub fn now(&self) -> u64 {
        (self.env.now)()
    }

    /// Who the following calls come from.
    pub fn set_caller(&mut self, caller: Caller) {
        self.caller = caller;
    }

    /// One line for the account log.
    fn note(&mut self, kind: u64, uid: u32, name: &[u8], actor: u32, detail: u32) {
        let mut record = LogRecord {
            seq: 0,
            time: (self.env.now)(),
            kind: kind as u32,
            uid,
            actor,
            pid: match self.caller {
                Caller::System => 0,
                Caller::App(pid) => pid,
            },
            detail,
            name: [0; 16],
        };
        put(&mut record.name, &name[..name.len().min(16)]);
        self.log.push(record);
    }

    /// The same about the account in `slot`.
    fn note_slot(&mut self, kind: u64, slot: usize, actor: u32, detail: u32) {
        if let Some(u) = self.db.as_ref().map(|db| *db.user(slot)) {
            self.note(kind, u.uid, u.name(), actor, detail);
        }
    }

    fn uid_at(&self, slot: usize) -> u32 {
        self.db.as_ref().map_or(USERS_LOG_NOBODY as u32, |db| db.user(slot).uid)
    }

    /// Puts the new log lines into their file once there is a store.
    pub fn save_log(&mut self) {
        if self.db.is_some() {
            let now = (self.env.uptime)();
            self.log.save(&mut self.io, now);
        }
    }

    /// A session was opened by the caller.
    pub fn session_opened(&mut self, uid: u32, name: &[u8]) {
        self.note(USERS_LOG_LOGON, uid, name, uid, 0);
        self.events.push((USERS_EVENT_SESSIONS, uid as u64));
    }

    /// A session is gone.
    pub fn session_closed(&mut self, uid: u32, name: &[u8]) {
        self.note(USERS_LOG_LOGOFF, uid, name, uid, 0);
        self.events.push((USERS_EVENT_SESSIONS, uid as u64));
    }

    /// SESSION_END of the session `id` of `uid`.
    pub fn end_session(&mut self, id: u64, uid: u32, name: &[u8], edit: &UserEdit) -> Result<(), u64> {
        let actor = self.actor(edit)?;
        let by = self.uid_at(actor);
        if by != uid && !self.is_admin(actor) {
            return Err(USERS_E_DENIED);
        }
        self.note(USERS_LOG_SESSION_ENDED, uid, name, by, id as u32);
        self.session_changes.push(SessionChange::EndOne { id });
        Ok(())
    }

    /// PROOF: the actor's password is right.
    pub fn proof(&mut self, edit: &UserEdit) -> Result<(), u64> {
        self.proven(edit).map(|_| ())
    }

    /// LOG_READ: the records for the actor's eyes, at most `max`, and
    /// the next `before` (0 at the end).
    pub fn read_log(&mut self, before: u64, max: usize, edit: &UserEdit) -> Result<(Vec<LogRecord>, u64), u64> {
        let actor = self.actor(edit)?;
        let (uid, admin) = (self.uid_at(actor), self.is_admin(actor));
        self.save_log();
        let mut records = self.log.read(before, |r| admin || r.uid == uid);
        let page: Vec<LogRecord> = records.by_ref().take(max).copied().collect();
        let next = if records.next().is_some() { page.last().map_or(0, |r| r.seq) } else { 0 };
        Ok((page, next))
    }

    fn app_locked(&self, uid: u32, now: u64) -> bool {
        self.app_failures.iter().any(|f| f.uid == uid && f.until > now)
    }

    /// Supplies a PBKDF2-SHA384 hash computed off the main loop so the
    /// immediately following `logon` / `prove_slot` verifies in O(1).
    pub fn set_precomputed(&mut self, salt: [u8; 16], iterations: u32, hash: [u8; 48]) {
        self.precomputed = Some((salt, iterations, hash));
    }

    /// Returns `(salt, iterations)` for `name` if the opened store has a
    /// `PBKDF2-SHA384` credential for that user (so the server loop can
    /// offload hashing to a worker thread without blocking IPC).
    pub fn logon_hash_params(&mut self, name: Option<&[u8]>) -> Option<([u8; 16], u32)> {
        let db = self.db.as_ref()?;
        let lookup: &[u8] = match name {
            None | Some(b"") => &self.seeds.first()?.name,
            Some(n) => n,
        };
        let slot = db.by_name(lookup)?;
        let u = db.user(slot);
        if u.algo == ALGO_PBKDF2_SHA384 {
            Some((u.salt, u.iterations))
        } else {
            None
        }
    }

    /// Whether the store is open.
    pub fn has_store(&self) -> bool {
        self.db.is_some()
    }

    /// Opens the store when it is not open yet: parse it, or create it
    /// from the facts. Answers whether it is open.
    pub fn ensure(&mut self) -> bool {
        if self.db.is_some() {
            return true;
        }
        let db = match self.io.load() {
            Ok(Some(bytes)) if !bytes.is_empty() => match Db::parse(&bytes) {
                Ok(db) => db,
                Err(_) => {
                    nomad::log::log(b"auth: users.db header damaged");
                    return false;
                }
            },
            Ok(None) | Ok(Some(_)) => match self.seed() {
                Ok(db) => db,
                Err(_) => return false,
            },
            Err(()) => return false,
        };
        if db.slots.iter().any(|s| *s == Slot::Damaged) {
            nomad::log::log(b"auth: users.db has damaged slots");
        }
        self.db = Some(db);
        self.events.push((USERS_EVENT_STORE, 0));
        true
    }

    /// A fresh store: the facts users, hashed.
    fn seed(&mut self) -> Result<Db, ()> {
        let mut db = Db::new();
        db.policy = self.seed_policy;
        for seed in &self.seeds {
            if !valid_name(&seed.name) || db.by_name(&seed.name).is_some() {
                continue;
            }
            let mut u = User::blank(&seed.name, seed.uid, seed.gid, seed.rights);
            if let Some(c) = &seed.credential {
                set_password(&mut u, c, db.policy.hash_iterations, self.env);
            }
            db.next_uid = db.next_uid.max(seed.uid.saturating_add(1));
            db.slots.push(Slot::Used(u));
        }
        // A store always starts with an administrator: the machine's
        // owner (the first facts user) when the facts name none.
        if db.admins() == 0
            && let Some(Slot::Used(owner)) = db.slots.first_mut()
        {
            owner.rights |= USERS_RIGHT_USERS as u32;
        }
        let mut file = Vec::with_capacity(BLOCK * (1 + db.slots.len()));
        file.extend_from_slice(&db.header());
        for s in &db.slots {
            if let Slot::Used(u) = s {
                file.extend_from_slice(&u.encode());
            }
        }
        self.io.write_at(0, &file)?;
        self.io.sync()?;
        nomad::log::log(b"auth: users.db created from facts");
        Ok(db)
    }

    fn write_slot(&mut self, slot: usize) -> Result<(), u64> {
        let db = self.db.as_ref().ok_or(USERS_E_NO_STORE)?;
        let block = match &db.slots[slot] {
            Slot::Used(u) => u.encode(),
            _ => [0u8; BLOCK],
        };
        self.io.write_at((BLOCK * (1 + slot)) as u64, &block).map_err(io_err)?;
        self.io.sync().map_err(io_err)
    }

    /// Puts `new` into the slot, on disk and in memory; a refused write
    /// leaves the old record in memory.
    fn commit(&mut self, slot: usize, new: Slot) -> Result<(), u64> {
        let db = self.db.as_mut().ok_or(USERS_E_NO_STORE)?;
        let old = core::mem::replace(&mut db.slots[slot], new);
        let written = self.write_slot(slot);
        if written.is_err()
            && let Some(db) = self.db.as_mut()
        {
            db.slots[slot] = old;
        }
        written
    }

    fn write_header(&mut self) -> Result<(), u64> {
        let block = self.db.as_ref().ok_or(USERS_E_NO_STORE)?.header();
        self.io.write_at(0, &block).map_err(io_err)?;
        self.io.sync().map_err(io_err)
    }

    // ---- the logon gate -------------------------------------------------

    /// The logon verdict: the store's hash, its lockout and its flags;
    /// the facts before the store opens.
    pub fn logon(&mut self, name: Option<&[u8]>, credential: Option<&[u8]>) -> Result<Projection, GateError> {
        if !self.ensure() {
            return self.facts_logon(name, credential);
        }
        let name = match name {
            None | Some(b"") => match self.seeds.first() {
                Some(s) => s.name.clone(),
                None => return Err(GateError::Refused),
            },
            Some(n) => n.to_vec(),
        };
        let now = (self.env.now)();
        let db = self.db.as_ref().ok_or(GateError::Refused)?;
        let slot = db.by_name(&name).ok_or(GateError::NoSuchPrincipal)?;
        match self.prove_slot(slot, credential, now, true) {
            // The password is right, the session waits for a new one.
            Ok(()) if self.must_change(slot) => Err(GateError::MustChange),
            Ok(()) => Ok(self.db.as_ref().map(|db| db.user(slot).projection()).ok_or(GateError::Refused)?),
            Err(USERS_E_DENIED) => Err(GateError::BadCredential),
            Err(_) => Err(GateError::Refused),
        }
    }

    /// The auto-logon target: the first facts user, as the store has it.
    pub fn default_projection(&mut self) -> Result<Projection, GateError> {
        let seed = self.seeds.first().ok_or(GateError::Refused)?.clone();
        if self.ensure()
            && let Some(db) = &self.db
            && let Some(slot) = db.by_name(&seed.name)
        {
            return Ok(db.user(slot).projection());
        }
        Ok(Projection { uid: seed.uid, gid: seed.gid, rights: seed.rights })
    }

    fn facts_logon(&self, name: Option<&[u8]>, credential: Option<&[u8]>) -> Result<Projection, GateError> {
        let seed = match name {
            None | Some(b"") => self.seeds.first(),
            Some(n) => self.seeds.iter().find(|s| s.name == n),
        }
        .ok_or(GateError::NoSuchPrincipal)?;
        let ok = match (&seed.credential, credential) {
            (None, None | Some(b"")) => true,
            (Some(stored), Some(p)) => equal(stored, p),
            _ => false,
        };
        if ok {
            Ok(Projection { uid: seed.uid, gid: seed.gid, rights: seed.rights })
        } else {
            Err(GateError::BadCredential)
        }
    }

    /// One proof against a slot: the lock, the lockout, the hash, and
    /// the bookkeeping (failure count, lockout, last logon) written
    /// back. `E_LOCKED` for a lockout, `E_DENIED` for anything else.
    fn prove_slot(&mut self, slot: usize, password: Option<&[u8]>, now: u64, logon: bool) -> Result<(), u64> {
        let pre = self.precomputed.take();
        let db = self.db.as_mut().ok_or(USERS_E_NO_STORE)?;
        let policy = db.policy;
        let u = db.user_mut(slot);
        if u.flags as u64 & USERS_FLAG_LOCKED != 0 {
            return Err(USERS_E_DENIED);
        }
        let uid = u.uid;
        let app = matches!(self.caller, Caller::App(_));
        // The login program has nothing to leave out where there is no
        // password; a program must not act for the user without a word.
        let password = password.filter(|p| app || u.algo != ALGO_NONE || !p.is_empty());
        if u.locked_until > now
            || (app && self.app_failures.iter().any(|f| f.uid == uid && f.until > now))
        {
            return Err(USERS_E_LOCKED);
        }
        let matched = match (u.algo, password, pre) {
            (ALGO_PBKDF2_SHA384, Some(_), Some((salt, iters, hash)))
                if salt == u.salt && iters == u.iterations =>
            {
                equal(&hash, &u.hash)
            }
            _ => verify(u, password),
        };
        if matched {
            self.app_failures.retain(|f| f.uid != uid);
            let cleared = !app && (u.failed != 0 || u.locked_until != 0);
            if cleared {
                u.failed = 0;
                u.locked_until = 0;
            }
            if logon {
                u.last_logon = now;
            }
            if cleared || logon {
                // Best effort: a failed bookkeeping write never refuses
                // a correct proof.
                let _ = self.write_slot(slot);
            }
            return Ok(());
        }
        let failed = if logon { USERS_LOG_LOGON_FAILED } else { USERS_LOG_PROOF_FAILED };
        if app {
            self.note_slot(failed, slot, USERS_LOG_NOBODY as u32, 0);
            if self.app_failed(uid, policy, now) {
                self.note_slot(USERS_LOG_LOCKED_OUT, slot, USERS_LOG_NOBODY as u32, 0);
            }
            return Err(USERS_E_DENIED);
        }
        u.failed += 1;
        let mut locked = false;
        if policy.lockout_attempts != 0 && u.failed >= policy.lockout_attempts {
            u.failed = 0;
            u.locked_until = now + policy.lockout_seconds as u64;
            locked = true;
        }
        let _ = self.write_slot(slot);
        self.note_slot(failed, slot, USERS_LOG_NOBODY as u32, 0);
        if locked {
            self.note_slot(USERS_LOG_LOCKED_OUT, slot, USERS_LOG_NOBODY as u32, 0);
            self.events.push((USERS_EVENT_CHANGED, uid as u64));
        }
        Err(USERS_E_DENIED)
    }

    /// Counts a program's failure; whether it locked programs out.
    fn app_failed(&mut self, uid: u32, policy: Policy, now: u64) -> bool {
        if policy.lockout_attempts == 0 {
            return false;
        }
        let at = match self.app_failures.iter().position(|f| f.uid == uid) {
            Some(at) => at,
            None => {
                self.app_failures.push(AppFailures { uid, failed: 0, until: 0 });
                self.app_failures.len() - 1
            }
        };
        let f = &mut self.app_failures[at];
        f.failed += 1;
        if f.failed >= policy.lockout_attempts {
            f.failed = 0;
            f.until = now + policy.lockout_seconds as u64;
            self.events.push((USERS_EVENT_CHANGED, uid as u64));
            return true;
        }
        false
    }

    fn must_change(&self, slot: usize) -> bool {
        self.db.as_ref().is_some_and(|db| db.user(slot).flags as u64 & USERS_FLAG_MUST_CHANGE != 0)
    }

    /// The actor of a change, one whose own password is in order.
    fn actor(&mut self, edit: &UserEdit) -> Result<usize, u64> {
        let slot = self.proven(edit)?;
        if self.must_change(slot) {
            return Err(USERS_E_MUST_CHANGE);
        }
        Ok(slot)
    }

    /// The actor of a change: its proof verified, its slot answered.
    fn proven(&mut self, edit: &UserEdit) -> Result<usize, u64> {
        if self.read_only {
            return Err(USERS_E_NO_STORE);
        }
        if !self.ensure() {
            return Err(USERS_E_NO_STORE);
        }
        let now = (self.env.now)();
        let name = text(&edit.actor);
        let slot = self.db.as_ref().and_then(|db| db.by_name(name)).ok_or(USERS_E_DENIED)?;
        let pass = text(&edit.actor_password);
        self.prove_slot(slot, Some(pass), now, false)?;
        Ok(slot)
    }

    fn is_admin(&self, slot: usize) -> bool {
        self.db.as_ref().is_some_and(|db| db.user(slot).is_admin())
    }

    fn check_password(&self, password: &[u8]) -> Result<(), u64> {
        let policy = self.db.as_ref().map_or(Policy::DEFAULT, |db| db.policy);
        if password.len() < policy.min_password as usize || password.len() > PASSWORD_MAX {
            return Err(USERS_E_WEAK_PASSWORD);
        }
        Ok(())
    }

    // ---- the operations -------------------------------------------------

    /// USER_LIST: the user at `cursor` (0 = the first) and the next
    /// cursor (0 at the end). Before the store: the facts users.
    pub fn list(&mut self, cursor: u64) -> Option<(UserInfo, u64)> {
        let now = (self.env.now)();
        if self.ensure() {
            let db = self.db.as_ref()?;
            let mut users = db.users().skip_while(|(i, _)| (*i as u64) < cursor);
            let (_, u) = users.next()?;
            let next = users.next().map_or(0, |(i, _)| i as u64);
            let mut info = u.info(now);
            if self.app_locked(u.uid, now) {
                info.flags |= USERS_FLAG_LOCKED_OUT as u32;
            }
            return Some((info, next));
        }
        let seed = self.seeds.get(cursor as usize)?;
        let mut u = User::blank(&seed.name, seed.uid, seed.gid, seed.rights);
        if seed.credential.is_some() {
            u.algo = ALGO_PBKDF2_SHA384;
        }
        if !valid_name(&seed.name) {
            put(&mut u.name, b"");
        }
        let next = if (cursor as usize + 1) < self.seeds.len() { cursor + 1 } else { 0 };
        Some((u.info(now), next))
    }

    /// Whether the store waits for its first account: the facts name nobody
    /// (`auth.mode setup`), and there never was one. A damaged slot was
    /// somebody's.
    fn ownerless(&mut self) -> bool {
        self.seeds.is_empty()
            && !self.read_only
            && self.ensure()
            && self.db.as_ref().is_some_and(|db| db.slots.iter().all(|s| *s == Slot::Free))
    }

    /// USER_ADD: the new uid. By an administrator, or the owner at the
    /// login program's screen (see [`Self::ownerless`]).
    pub fn add(&mut self, edit: &UserEdit) -> Result<u64, u64> {
        let at_the_screen = matches!(self.caller, Caller::System) && text(&edit.actor).is_empty();
        let (actor, edit) = if at_the_screen && self.ownerless() {
            let rights = authabi::AUTH_RIGHTS_ALL as u32;
            (None, UserEdit { name: edit.name, password: edit.password, rights, ..UserEdit::ZERO })
        } else {
            let actor = self.actor(edit)?;
            if !self.is_admin(actor) {
                return Err(USERS_E_DENIED);
            }
            (Some(actor), *edit)
        };
        let edit = &edit;
        let name = text(&edit.name);
        if !proper_edit(edit, None) {
            return Err(USERS_E_BAD_FIELD);
        }
        let password = text(&edit.password);
        self.check_password(password)?;
        let env = self.env;
        let db = self.db.as_mut().ok_or(USERS_E_NO_STORE)?;
        if db.by_name(name).is_some() {
            return Err(USERS_E_EXISTS);
        }
        let uid = if edit.uid != 0 {
            if db.by_uid(edit.uid as u64).is_some() {
                return Err(USERS_E_EXISTS);
            }
            edit.uid
        } else {
            let mut uid = db.next_uid;
            while db.by_uid(uid as u64).is_some() {
                uid += 1;
            }
            uid
        };
        let slot = match db.slots.iter().position(|s| *s == Slot::Free) {
            Some(free) => free,
            None if db.slots.len() < SLOTS_MAX => {
                db.slots.push(Slot::Free);
                db.slots.len() - 1
            }
            None => return Err(USERS_E_FULL),
        };
        let gid = if edit.gid != 0 { edit.gid } else { uid };
        let mut u = User::blank(name, uid, gid, effective_rights(edit.rights));
        u.flags = edit.flags & (USERS_FLAG_LOCKED | USERS_FLAG_MUST_CHANGE) as u32;
        u.display = edit.display;
        u.avatar = edit.avatar;
        if !text(&edit.session).is_empty() {
            u.session = edit.session;
        }
        u.locale = edit.locale;
        u.keymap = edit.keymap;
        set_password(&mut u, password, db.policy.hash_iterations, env);
        // The header first (the slot count, the spent uid): a crash
        // between the two writes leaves a gap, never a uid given out
        // twice or a slot past the count.
        let old = db.next_uid;
        db.next_uid = old.max(uid.saturating_add(1));
        if let Err(e) = self.write_header() {
            if let Some(db) = self.db.as_mut() {
                db.next_uid = old;
            }
            return Err(e);
        }
        self.commit(slot, Slot::Used(u))?;
        let by = actor.map_or(uid, |a| self.uid_at(a));
        self.note_slot(USERS_LOG_ADDED, slot, by, 0);
        self.events.push((USERS_EVENT_ADDED, uid as u64));
        Ok(uid as u64)
    }

    /// USER_UPDATE: the fields the mask names.
    pub fn update(&mut self, uid: u64, fields: u64, edit: &UserEdit) -> Result<(), u64> {
        if fields & !(OWN_FIELDS | ADMIN_FIELDS) != 0 {
            return Err(USERS_E_BAD_FIELD);
        }
        let actor = self.actor(edit)?;
        let admin = self.is_admin(actor);
        let db = self.db.as_ref().ok_or(USERS_E_NO_STORE)?;
        let slot = db.by_uid(uid).ok_or(USERS_E_NO_USER)?;
        if !admin && (slot != actor || fields & ADMIN_FIELDS != 0) {
            return Err(USERS_E_DENIED);
        }
        if !proper_edit(edit, Some(fields)) {
            return Err(USERS_E_BAD_FIELD);
        }
        // The last administrator stays one: no rights cut, no lock.
        let before = *db.user(slot);
        let mut after = before;
        if fields & USERS_FIELD_RIGHTS != 0 {
            after.rights = effective_rights(edit.rights);
        }
        let mut unlocked = false;
        if fields & USERS_FIELD_FLAGS != 0 {
            after.flags = edit.flags & (USERS_FLAG_LOCKED | USERS_FLAG_MUST_CHANGE) as u32;
            // LOCKED_OUT absent from the new word: the lockout ends.
            if edit.flags as u64 & USERS_FLAG_LOCKED_OUT == 0 {
                after.locked_until = 0;
                after.failed = 0;
                unlocked = true;
            }
        }
        if before.is_admin() && !after.is_admin() && db.admins() == 1 {
            return Err(USERS_E_LAST_ADMIN);
        }
        if fields & USERS_FIELD_GID != 0 {
            after.gid = edit.gid;
        }
        if fields & USERS_FIELD_DISPLAY != 0 {
            after.display = edit.display;
        }
        if fields & USERS_FIELD_AVATAR != 0 {
            after.avatar = edit.avatar;
        }
        if fields & USERS_FIELD_SESSION != 0 {
            after.session = edit.session;
        }
        if fields & USERS_FIELD_LOCALE != 0 {
            after.locale = edit.locale;
        }
        if fields & USERS_FIELD_KEYMAP != 0 {
            after.keymap = edit.keymap;
        }
        after.generation = after.generation.wrapping_add(1);
        self.commit(slot, Slot::Used(after))?;
        if unlocked {
            self.app_failures.retain(|f| f.uid != after.uid);
        }
        if after.flags & !before.flags & USERS_FLAG_LOCKED as u32 != 0 {
            self.session_changes.push(SessionChange::End { uid: after.uid });
        } else if (after.gid, after.rights) != (before.gid, before.rights) {
            let Projection { uid, gid, rights } = after.projection();
            self.session_changes.push(SessionChange::Update { uid, gid, rights });
        }
        self.note_slot(USERS_LOG_CHANGED, slot, self.uid_at(actor), fields as u32);
        self.events.push((USERS_EVENT_CHANGED, uid));
        Ok(())
    }

    /// USER_REMOVE (RIGHT_USERS; never the last administrator).
    pub fn remove(&mut self, uid: u64, edit: &UserEdit) -> Result<(), u64> {
        let actor = self.actor(edit)?;
        if !self.is_admin(actor) {
            return Err(USERS_E_DENIED);
        }
        let db = self.db.as_ref().ok_or(USERS_E_NO_STORE)?;
        let slot = db.by_uid(uid).ok_or(USERS_E_NO_USER)?;
        let gone = *db.user(slot);
        let by = self.uid_at(actor);
        if db.user(slot).is_admin() && db.admins() == 1 {
            return Err(USERS_E_LAST_ADMIN);
        }
        self.commit(slot, Slot::Free)?;
        self.app_failures.retain(|f| f.uid != gone.uid);
        self.session_changes.push(SessionChange::End { uid: gone.uid });
        self.note(USERS_LOG_REMOVED, gone.uid, gone.name(), by, 0);
        self.events.push((USERS_EVENT_REMOVED, uid));
        Ok(())
    }

    /// USER_PASSWORD: the user itself (its old password as the actor's
    /// proof) or an administrator.
    pub fn password(&mut self, uid: u64, edit: &UserEdit) -> Result<(), u64> {
        let actor = self.proven(edit)?;
        let admin = self.is_admin(actor);
        let slot = self.db.as_ref().and_then(|db| db.by_uid(uid)).ok_or(USERS_E_NO_USER)?;
        if !admin && slot != actor {
            return Err(USERS_E_DENIED);
        }
        if slot != actor && self.must_change(actor) {
            return Err(USERS_E_MUST_CHANGE);
        }
        let password = text(&edit.password);
        self.check_password(password)?;
        if slot == actor && password == text(&edit.actor_password) {
            return Err(USERS_E_SAME_PASSWORD);
        }
        let env = self.env;
        let db = self.db.as_ref().ok_or(USERS_E_NO_STORE)?;
        let iterations = db.policy.hash_iterations;
        let mut u = *db.user(slot);
        set_password(&mut u, password, iterations, env);
        u.flags &= !(USERS_FLAG_MUST_CHANGE as u32);
        u.generation = u.generation.wrapping_add(1);
        self.commit(slot, Slot::Used(u))?;
        // A reset by someone else closes what the old password opened.
        if slot != actor {
            self.session_changes.push(SessionChange::End { uid: u.uid });
        }
        self.note_slot(USERS_LOG_PASSWORD, slot, self.uid_at(actor), 0);
        self.events.push((USERS_EVENT_CHANGED, uid));
        Ok(())
    }

    /// SETTINGS_GET.
    pub fn settings(&mut self, source: &[u8]) -> Settings {
        self.ensure();
        let policy = self.db.as_ref().map_or(Policy::DEFAULT, |db| db.policy);
        let mut s = Settings {
            min_password: policy.min_password,
            lockout_attempts: policy.lockout_attempts,
            lockout_seconds: policy.lockout_seconds,
            hash_iterations: policy.hash_iterations,
            source: [0; 16],
            actor: [0; 32],
            actor_password: [0; 64],
        };
        put(&mut s.source, &source[..source.len().min(15)]);
        s
    }

    /// SETTINGS_SET (RIGHT_USERS).
    pub fn set_settings(&mut self, s: &Settings) -> Result<(), u64> {
        let mut edit = UserEdit::ZERO;
        edit.actor = s.actor;
        edit.actor_password = s.actor_password;
        let actor = self.actor(&edit)?;
        if !self.is_admin(actor) {
            return Err(USERS_E_DENIED);
        }
        let policy = Policy {
            min_password: s.min_password,
            lockout_attempts: s.lockout_attempts,
            lockout_seconds: s.lockout_seconds,
            hash_iterations: s.hash_iterations,
        };
        if !policy.valid() {
            return Err(USERS_E_BAD_FIELD);
        }
        let db = self.db.as_mut().ok_or(USERS_E_NO_STORE)?;
        let old = core::mem::replace(&mut db.policy, policy);
        if let Err(e) = self.write_header() {
            if let Some(db) = self.db.as_mut() {
                db.policy = old;
            }
            return Err(e);
        }
        self.note_slot(USERS_LOG_SETTINGS, actor, self.uid_at(actor), 0);
        self.events.push((USERS_EVENT_SETTINGS, 0));
        Ok(())
    }
}

fn set_password(u: &mut User, password: &[u8], iterations: u32, env: Env) {
    let mut salt = [0u8; 16];
    (env.random)(&mut salt);
    u.algo = ALGO_PBKDF2_SHA384;
    u.iterations = iterations;
    u.salt = salt;
    u.hash = hash_password(password, &salt, iterations);
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;
    use core::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct MemFile {
        bytes: Rc<RefCell<Option<Vec<u8>>>>,
        broken: Rc<RefCell<bool>>,
        log: Rc<RefCell<Vec<u8>>>,
        ready: Rc<RefCell<bool>>,
    }

    impl StoreIo for MemFile {
        fn load_log(&mut self) -> Result<Vec<u8>, ()> {
            Ok(self.log.borrow().clone())
        }
        fn write_log(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ()> {
            let mut log = self.log.borrow_mut();
            let end = offset as usize + bytes.len();
            if log.len() < end {
                log.resize(end, 0);
            }
            log[offset as usize..end].copy_from_slice(bytes);
            Ok(())
        }
        fn load(&mut self) -> Result<Option<Vec<u8>>, ()> {
            if !*self.ready.borrow() {
                return Err(());
            }
            let mut b = self.bytes.borrow_mut();
            match &*b {
                Some(bytes) => Ok(Some(bytes.clone())),
                None => {
                    *b = Some(Vec::new());
                    Ok(None)
                }
            }
        }
        fn write_at(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ()> {
            if *self.broken.borrow() {
                return Err(());
            }
            let mut b = self.bytes.borrow_mut();
            let file = b.as_mut().ok_or(())?;
            let end = offset as usize + bytes.len();
            if file.len() < end {
                file.resize(end, 0);
            }
            file[offset as usize..end].copy_from_slice(bytes);
            Ok(())
        }
        fn sync(&mut self) -> Result<(), ()> {
            Ok(())
        }
    }

    fn now() -> u64 {
        1_000_000
    }
    fn random(out: &mut [u8]) {
        for (i, b) in out.iter_mut().enumerate() {
            *b = i as u8 ^ 0x5A;
        }
    }
    const ENV: Env = Env { now, uptime: now, random };

    fn seeds() -> Vec<Seed> {
        vec![
            Seed { name: b"root".to_vec(), uid: 0, gid: 0, rights: 0xFFFF_FFFF, credential: Some(b"rootpass".to_vec()) },
            Seed { name: b"sergey".to_vec(), uid: 1000, gid: 1000, rights: 7, credential: Some(b"s3cret".to_vec()) },
        ]
    }

    fn plane(file: &MemFile) -> Plane<MemFile> {
        let mut p = Plane::new(file.clone(), ENV, seeds(), false);
        // Fast hashes for the tests.
        p.seed_policy.hash_iterations = 1000;
        p.ensure();
        p
    }

    fn edit(actor: &[u8], pass: &[u8]) -> UserEdit {
        let mut e = UserEdit::ZERO;
        put(&mut e.actor, actor);
        put(&mut e.actor_password, pass);
        e
    }

    fn owner(name: &[u8], password: &[u8]) -> UserEdit {
        let mut e = UserEdit::ZERO;
        put(&mut e.name, name);
        put(&mut e.password, password);
        e
    }

    #[test]
    fn the_first_account_is_made_at_the_screen_once() {
        let file = MemFile::default();
        let mut p = Plane::new(file.clone(), ENV, Vec::new(), false);
        p.seed_policy.hash_iterations = 1000;
        // No store yet: nobody is listed, and nobody is made.
        assert!(p.list(0).is_none() && !p.has_store());
        assert_eq!(p.add(&owner(b"olena", b"long enough")), Err(USERS_E_NO_STORE));
        *file.ready.borrow_mut() = true;
        assert!(p.list(0).is_none() && p.has_store());
        assert_eq!(p.logon(None, None), Err(GateError::Refused));
        // Not for a program, whatever door it has.
        p.set_caller(Caller::App(7));
        assert_eq!(p.add(&owner(b"olena", b"long enough")), Err(USERS_E_DENIED));
        p.set_caller(Caller::System);
        assert_eq!(p.add(&owner(b"Olena", b"long enough")), Err(USERS_E_BAD_FIELD));
        assert_eq!(p.add(&owner(b"olena", b"short")), Err(USERS_E_WEAK_PASSWORD));
        // The rest of the frame does not count: the owner has everything.
        let mut asked = owner(b"olena", b"long enough");
        (asked.flags, asked.rights, asked.uid) = (USERS_FLAG_LOCKED as u32, 1, 5);
        assert_eq!(p.add(&asked), Ok(FIRST_UID as u64));
        let (info, next) = p.list(0).unwrap();
        assert_eq!((info.uid, info.rights, info.flags, next), (FIRST_UID, u32::MAX, 0, 0));
        assert_eq!(p.logon(Some(b"olena"), Some(b"long enough")).unwrap().uid, FIRST_UID);
        // The second one needs the first.
        assert_eq!(p.add(&owner(b"taras", b"long enough")), Err(USERS_E_DENIED));
        // Nor does a restart open the door again.
        let mut q = Plane::new(file.clone(), ENV, Vec::new(), false);
        assert_eq!(q.add(&owner(b"taras", b"long enough")), Err(USERS_E_DENIED));
        // A damaged record was somebody's.
        file.bytes.borrow_mut().as_mut().unwrap()[BLOCK + 40] ^= 1;
        let mut r = Plane::new(file.clone(), ENV, Vec::new(), false);
        assert!(r.list(0).is_none());
        assert_eq!(r.add(&owner(b"taras", b"long enough")), Err(USERS_E_DENIED));
    }

    #[test]
    fn power_lost_while_the_owner_is_made_leaves_the_question() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = Plane::new(file.clone(), ENV, Vec::new(), false);
        p.seed_policy.hash_iterations = 1000;
        p.add(&owner(b"olena", b"long enough")).unwrap();
        // The header has reached the disk, the record has not.
        file.bytes.borrow_mut().as_mut().unwrap().truncate(BLOCK);
        let mut q = Plane::new(file.clone(), ENV, Vec::new(), false);
        assert!(q.list(0).is_none() && q.has_store());
        assert!(q.add(&owner(b"taras", b"long enough")).is_ok());
    }

    #[test]
    fn no_password_is_an_empty_one_at_the_screen_only() {
        let file = MemFile::default();
        let live = vec![Seed { name: b"user".to_vec(), uid: 1000, gid: 1000, rights: 7, credential: None }];
        let mut p = Plane::new(file.clone(), ENV, live, false);
        for ready in [false, true] {
            *file.ready.borrow_mut() = ready;
            assert_ne!(p.list(0).unwrap().0.flags as u64 & USERS_FLAG_NO_PASSWORD, 0);
            assert!(p.logon(Some(b"user"), Some(b"")).is_ok());
            assert!(p.logon(Some(b"user"), None).is_ok());
            assert_eq!(p.logon(Some(b"user"), Some(b"x")), Err(GateError::BadCredential));
        }
        assert_eq!(p.proof(&edit(b"user", b"")), Ok(()));
        p.set_caller(Caller::App(7));
        assert_eq!(p.proof(&edit(b"user", b"")), Err(USERS_E_DENIED));
        // One with a password has another answer, store or no store.
        let mut q = Plane::new(MemFile::default(), ENV, seeds(), false);
        assert_eq!(q.list(0).unwrap().0.flags, 0);
    }

    #[test]
    fn before_the_store_the_facts_answer_and_changes_refuse() {
        let file = MemFile::default();
        let mut p = Plane::new(file.clone(), ENV, seeds(), false);
        p.seed_policy.hash_iterations = 1000;
        assert_eq!(p.logon(Some(b"sergey"), Some(b"s3cret")).unwrap().uid, 1000);
        assert_eq!(p.logon(Some(b"sergey"), Some(b"nope")), Err(GateError::BadCredential));
        let (info, next) = p.list(0).unwrap();
        assert_eq!(text(&info.name), b"root");
        assert_eq!(next, 1);
        assert_eq!(p.list(1).unwrap().1, 0);
        assert_eq!(p.add(&edit(b"root", b"rootpass")), Err(USERS_E_NO_STORE));
        // The root arrives: the next call creates the store from the
        // facts, hashed, and the facts passwords keep working.
        *file.ready.borrow_mut() = true;
        assert_eq!(p.logon(Some(b"sergey"), Some(b"s3cret")).unwrap().uid, 1000);
        assert!(p.events.contains(&(USERS_EVENT_STORE, 0)));
        let bytes = file.bytes.borrow().clone().unwrap();
        assert_eq!(bytes.len(), BLOCK * 3);
        assert!(!bytes.windows(6).any(|w| w == b"s3cret"), "no plaintext in the store");
        let db = Db::parse(&bytes).unwrap();
        assert_eq!(db.users().count(), 2);
    }

    #[test]
    fn the_owner_becomes_the_administrator_when_the_facts_name_none() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = Plane::new(file.clone(), ENV, seeds()[1..].to_vec(), false);
        p.seed_policy.hash_iterations = 1000;
        assert!(p.ensure());
        let (info, _) = p.list(0).unwrap();
        assert_eq!(info.rights as u64, 7 | USERS_RIGHT_USERS);
    }

    #[test]
    fn add_list_password_and_remove_round_trip_through_the_file() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = plane(&file);
        let mut e = edit(b"root", b"rootpass");
        put(&mut e.name, b"anna");
        put(&mut e.password, b"short");
        assert_eq!(p.add(&e), Err(USERS_E_WEAK_PASSWORD));
        put(&mut e.password, b"long enough");
        put(&mut e.display, "Анна".as_bytes());
        let uid = p.add(&e).unwrap();
        assert_eq!(uid, 1001);
        assert_eq!(p.add(&e), Err(USERS_E_EXISTS));
        // A second server reads the same file.
        let mut q = Plane::new(file.clone(), ENV, seeds(), false);
        assert_eq!(q.logon(Some(b"anna"), Some(b"long enough")).unwrap().uid, 1001);
        let (third, next) = q.list(2).unwrap();
        assert_eq!(text(&third.display), "Анна".as_bytes());
        assert_eq!(next, 0);
        // Anna changes her own password with the old one as proof.
        let mut own = edit(b"anna", b"long enough");
        put(&mut own.password, b"newer password");
        q.password(uid, &own).unwrap();
        assert_eq!(q.logon(Some(b"anna"), Some(b"long enough")), Err(GateError::BadCredential));
        assert!(q.logon(Some(b"anna"), Some(b"newer password")).is_ok());
        // She may not change sergey's.
        assert_eq!(q.password(1000, &edit(b"anna", b"newer password")), Err(USERS_E_DENIED));
        // Nor add users.
        let mut add = edit(b"anna", b"newer password");
        put(&mut add.name, b"bob");
        put(&mut add.password, b"12345678");
        assert_eq!(q.add(&add), Err(USERS_E_DENIED));
        // The admin removes her; the slot is reused.
        q.remove(uid, &edit(b"root", b"rootpass")).unwrap();
        assert_eq!(q.logon(Some(b"anna"), Some(b"newer password")), Err(GateError::NoSuchPrincipal));
        let mut add = edit(b"root", b"rootpass");
        put(&mut add.name, b"bob");
        put(&mut add.password, b"12345678");
        assert_eq!(q.add(&add).unwrap(), 1002);
        assert_eq!(file.bytes.borrow().as_ref().unwrap().len(), BLOCK * 4);
        assert!(q.events.contains(&(USERS_EVENT_REMOVED, uid)));
    }

    #[test]
    fn the_last_admin_stays_and_lockouts_count() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = plane(&file);
        let root = edit(b"root", b"rootpass");
        assert_eq!(p.remove(0, &root), Err(USERS_E_LAST_ADMIN));
        let mut cut = root;
        cut.rights = 1;
        assert_eq!(p.update(0, USERS_FIELD_RIGHTS, &cut), Err(USERS_E_LAST_ADMIN));
        // Sergey edits his own display name, not his rights.
        let mut own = edit(b"sergey", b"s3cret");
        put(&mut own.display, b"Sergey");
        p.update(1000, USERS_FIELD_DISPLAY, &own).unwrap();
        assert_eq!(p.update(1000, USERS_FIELD_RIGHTS, &own), Err(USERS_E_DENIED));
        assert_eq!(p.update(1000, 1 << 20, &own), Err(USERS_E_BAD_FIELD));
        // Five wrong proofs lock sergey out; the right one then waits.
        for _ in 0..5 {
            assert_eq!(p.logon(Some(b"sergey"), Some(b"wrong")), Err(GateError::BadCredential));
        }
        assert_eq!(p.logon(Some(b"sergey"), Some(b"s3cret")), Err(GateError::Refused));
        let (info, _) = p.list(1).unwrap();
        assert_ne!(info.flags as u64 & USERS_FLAG_LOCKED_OUT, 0);
        // The admin clears it.
        let mut clear = root;
        clear.flags = 0;
        p.update(1000, USERS_FIELD_FLAGS, &clear).unwrap();
        assert!(p.logon(Some(b"sergey"), Some(b"s3cret")).is_ok());
    }

    #[test]
    fn a_program_cannot_lock_the_console_out() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = plane(&file);
        p.set_caller(Caller::App(7));
        for _ in 0..5 {
            assert_eq!(p.set_settings(&Settings { actor: edit(b"root", b"x").actor, ..p_settings() }), Err(USERS_E_DENIED));
        }
        // Programs are shut out, with the right password too; LOGON from
        // a program is the same road.
        assert_eq!(p.password(0, &edit(b"root", b"rootpass")), Err(USERS_E_LOCKED));
        assert_eq!(p.logon(Some(b"root"), Some(b"rootpass")), Err(GateError::Refused));
        assert_ne!(p.list(0).unwrap().0.flags as u64 & USERS_FLAG_LOCKED_OUT, 0);
        // The console is not, and its success lifts the programs' lock.
        p.set_caller(Caller::System);
        assert!(p.logon(Some(b"root"), Some(b"rootpass")).is_ok());
        assert_eq!(p.list(0).unwrap().0.flags as u64 & USERS_FLAG_LOCKED_OUT, 0);
        // The console's own lockout binds programs as well.
        for _ in 0..5 {
            let _ = p.logon(Some(b"sergey"), Some(b"wrong"));
        }
        p.set_caller(Caller::App(7));
        assert_eq!(p.update(1000, 0, &edit(b"sergey", b"s3cret")), Err(USERS_E_LOCKED));
    }

    fn p_settings() -> Settings {
        Settings {
            min_password: 8,
            lockout_attempts: 5,
            lockout_seconds: 60,
            hash_iterations: 1000,
            source: [0; 16],
            actor: [0; 32],
            actor_password: [0; 64],
        }
    }

    #[test]
    fn a_flagged_account_changes_its_password_before_anything_else() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = plane(&file);
        let mut flag = edit(b"root", b"rootpass");
        flag.flags = USERS_FLAG_MUST_CHANGE as u32;
        p.update(1000, USERS_FIELD_FLAGS, &flag).unwrap();
        // A flag alone ends no session.
        assert!(p.session_changes.is_empty());
        assert_eq!(p.logon(Some(b"sergey"), Some(b"s3cret")), Err(GateError::MustChange));
        assert_eq!(p.logon(Some(b"sergey"), Some(b"wrong")), Err(GateError::BadCredential));
        let mut own = edit(b"sergey", b"s3cret");
        assert_eq!(p.update(1000, USERS_FIELD_DISPLAY, &own), Err(USERS_E_MUST_CHANGE));
        put(&mut own.password, b"s3cret");
        p.db.as_mut().unwrap().policy.min_password = 6;
        assert_eq!(p.password(1000, &own), Err(USERS_E_SAME_PASSWORD));
        put(&mut own.password, b"a new one");
        p.password(1000, &own).unwrap();
        assert!(p.session_changes.is_empty(), "one's own change keeps one's sessions");
        assert!(p.logon(Some(b"sergey"), Some(b"a new one")).is_ok());
        // A flagged administrator manages nobody.
        p.update(0, USERS_FIELD_FLAGS, &flag).unwrap();
        let mut reset = edit(b"root", b"rootpass");
        put(&mut reset.password, b"for sergey");
        assert_eq!(p.password(1000, &reset), Err(USERS_E_MUST_CHANGE));
        assert_eq!(p.remove(1000, &reset), Err(USERS_E_MUST_CHANGE));
    }

    #[test]
    fn locks_removals_resets_and_rights_reach_the_sessions() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = plane(&file);
        let mut e = edit(b"root", b"rootpass");
        put(&mut e.password, b"from the admin");
        p.password(1000, &e).unwrap();
        assert_eq!(p.session_changes.pop(), Some(SessionChange::End { uid: 1000 }));
        e.rights = 1;
        p.update(1000, USERS_FIELD_RIGHTS, &e).unwrap();
        assert_eq!(p.session_changes.pop(), Some(SessionChange::Update { uid: 1000, gid: 1000, rights: 1 }));
        e.flags = USERS_FLAG_LOCKED as u32;
        p.update(1000, USERS_FIELD_FLAGS, &e).unwrap();
        assert_eq!(p.session_changes.pop(), Some(SessionChange::End { uid: 1000 }));
        // Locked already: nothing new to end.
        p.update(1000, USERS_FIELD_FLAGS, &e).unwrap();
        assert!(p.session_changes.is_empty());
        p.remove(1000, &e).unwrap();
        assert_eq!(p.session_changes.pop(), Some(SessionChange::End { uid: 1000 }));
    }

    #[test]
    fn a_refused_write_changes_nothing_in_memory() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = plane(&file);
        let mut e = edit(b"root", b"rootpass");
        put(&mut e.name, b"anna");
        put(&mut e.password, b"long enough");
        e.rights = 1;
        *file.broken.borrow_mut() = true;
        assert_eq!(p.add(&e), Err(USERS_E_IO));
        assert_eq!(p.remove(1000, &e), Err(USERS_E_IO));
        assert_eq!(p.update(1000, USERS_FIELD_RIGHTS, &e), Err(USERS_E_IO));
        assert_eq!(p.password(1000, &e), Err(USERS_E_IO));
        assert!(p.session_changes.is_empty());
        *file.broken.borrow_mut() = false;
        assert_eq!(p.db.as_ref().unwrap().users().count(), 2);
        assert_eq!(p.logon(Some(b"sergey"), Some(b"s3cret")).unwrap().rights, 7);
        assert_eq!(p.add(&e).unwrap(), 1001);
        // An explicit low uid still lands inside the header's count.
        e.uid = 500;
        put(&mut e.name, b"low");
        p.add(&e).unwrap();
        assert_eq!(Db::parse(&file.bytes.borrow().clone().unwrap()).unwrap().users().count(), 4);
    }

    #[test]
    fn an_account_without_service_bits_holds_the_default_ones() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = plane(&file);
        let mut e = edit(b"root", b"rootpass");
        put(&mut e.name, b"anna");
        put(&mut e.password, b"long enough");
        let uid = p.add(&e).unwrap();
        assert_eq!(p.logon(Some(b"anna"), Some(b"long enough")).unwrap().rights as u64, USERS_RIGHTS_DEFAULT);
        // The old stores' zero reads the same way.
        let db = p.db.as_mut().unwrap();
        let slot = db.by_uid(uid).unwrap();
        db.user_mut(slot).rights = USERS_RIGHT_USERS as u32;
        assert_eq!(
            p.logon(Some(b"anna"), Some(b"long enough")).unwrap().rights as u64,
            USERS_RIGHT_USERS | USERS_RIGHTS_DEFAULT
        );
        // LOGON cannot carry a longer name.
        put(&mut e.name, b"sixteen-letters0");
        assert_eq!(p.add(&e), Err(USERS_E_BAD_FIELD));
    }

    #[test]
    fn the_log_names_the_actor_and_shows_each_user_their_own() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = plane(&file);
        let root = edit(b"root", b"rootpass");
        let mut e = root;
        e.rights = 1;
        let _ = p.logon(Some(b"sergey"), Some(b"wrong"));
        p.set_caller(Caller::App(7));
        p.update(1000, USERS_FIELD_RIGHTS, &e).unwrap();
        p.end_session(5, 1000, b"sergey", &root).unwrap();
        assert_eq!(p.session_changes.pop(), Some(SessionChange::EndOne { id: 5 }));
        // One's own session, not another's.
        assert!(p.end_session(6, 1000, b"sergey", &edit(b"sergey", b"s3cret")).is_ok());
        assert_eq!(p.end_session(6, 0, b"root", &edit(b"sergey", b"s3cret")), Err(USERS_E_DENIED));
        p.set_settings(&Settings { actor: root.actor, actor_password: root.actor_password, ..p_settings() }).unwrap();
        let (all, next) = p.read_log(0, 2, &root).unwrap();
        assert_eq!(all.iter().map(|r| r.kind as u64).collect::<Vec<_>>(), [USERS_LOG_SETTINGS, USERS_LOG_SESSION_ENDED]);
        let (rest, end) = p.read_log(next, 9, &root).unwrap();
        assert_eq!(end, 0);
        let seen: Vec<_> = rest.iter().map(|r| (r.kind as u64, r.uid, r.actor, r.pid)).collect();
        assert_eq!(
            seen,
            [
                (USERS_LOG_SESSION_ENDED, 1000, 0, 7),
                (USERS_LOG_CHANGED, 1000, 0, 7),
                (USERS_LOG_LOGON_FAILED, 1000, USERS_LOG_NOBODY as u32, 0)
            ]
        );
        assert_eq!(text(&rest[0].name), b"sergey");
        let (own, _) = p.read_log(0, 9, &edit(b"sergey", b"s3cret")).unwrap();
        assert!(own.len() == 4 && own.iter().all(|r| r.uid == 1000));
        assert!(p.proof(&root).is_ok());
        assert_eq!(p.proof(&edit(b"root", b"nope")), Err(USERS_E_DENIED));
    }

    #[test]
    fn a_damaged_slot_is_skipped_and_never_reused() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let _ = plane(&file);
        file.bytes.borrow_mut().as_mut().unwrap()[BLOCK + 130] ^= 1;
        let mut p = Plane::new(file.clone(), ENV, seeds(), false);
        assert_eq!(p.logon(Some(b"root"), Some(b"rootpass")), Err(GateError::NoSuchPrincipal));
        assert!(p.logon(Some(b"sergey"), Some(b"s3cret")).is_ok());
        assert_eq!(text(&p.list(0).unwrap().0.name), b"sergey");
        assert_eq!(Db::parse(&file.bytes.borrow().clone().unwrap()).unwrap().slots[0], Slot::Damaged);
        // A header CRC failure refuses the store: the facts answer.
        file.bytes.borrow_mut().as_mut().unwrap()[20] ^= 1;
        let mut q = Plane::new(file.clone(), ENV, seeds(), false);
        assert!(!q.ensure());
        assert!(q.logon(Some(b"root"), Some(b"rootpass")).is_ok());
    }

    #[test]
    fn settings_need_an_admin_and_a_sane_policy() {
        let file = MemFile { ready: Rc::new(RefCell::new(true)), ..Default::default() };
        let mut p = plane(&file);
        let mut s = p.settings(b"local");
        assert_eq!(text(&s.source), b"local");
        s.min_password = 12;
        put(&mut s.actor, b"sergey");
        put(&mut s.actor_password, b"s3cret");
        assert_eq!(p.set_settings(&s), Err(USERS_E_DENIED));
        put(&mut s.actor, b"root");
        put(&mut s.actor_password, b"rootpass");
        s.hash_iterations = 10;
        assert_eq!(p.set_settings(&s), Err(USERS_E_BAD_FIELD));
        s.hash_iterations = 1000;
        p.set_settings(&s).unwrap();
        let mut q = Plane::new(file.clone(), ENV, seeds(), false);
        assert_eq!(q.settings(b"local").min_password, 12);
        // A read-only (remote) plane changes nothing.
        let mut r = Plane::new(file.clone(), ENV, seeds(), true);
        assert_eq!(r.set_settings(&s), Err(USERS_E_NO_STORE));
    }
}
