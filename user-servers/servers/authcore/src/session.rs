//! The session table: fixed-capacity, allocation-free, one session
//! per calling brand (the per-brand isolation convention — the same
//! shape SRV.FS keeps its handle tables in). The id is a monotonic
//! checked counter (never reused); the ledger is a fixed inline array
//! (the per-session mint budget); the `auto`-bound sessions carry
//! their last-seen stamp so a fresh brand at capacity evicts the
//! stalest of them instead of wedging the table — an evicted auto
//! session rebinds silently, its semantics are stateless.

use authabi::VOID_CAP;

use crate::{LEDGER_MAX, SESSIONS_MAX};

/// One session's minted-cap ledger — a fixed inline array: the
/// per-session mint budget. A client that asks past the budget is
/// refused (`AUTH_E_NO_MEMORY`) *before* the mint is requested — the
/// kernel never sees a cap the core cannot track. `LOGOFF`, a
/// re-logon and an eviction hand the whole ledger to the shell (the
/// best-effort revocation pass, §13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ledger {
    caps: [u64; LEDGER_MAX],
    len: usize,
}

impl Ledger {
    pub const EMPTY: Self = Self { caps: [VOID_CAP; LEDGER_MAX], len: 0 };

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == LEDGER_MAX
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Records a mint. The budget is the core's policy — `bundle_cap`
    /// checks `is_full` before requesting the mint and nothing
    /// interleaves with a mint's completion, so a `Full` here is the
    /// caller's bug (the core answers it fail-closed regardless).
    pub fn push(&mut self, cap: u64) -> Result<(), LedgerFull> {
        if self.len == LEDGER_MAX {
            return Err(LedgerFull);
        }
        self.caps[self.len] = cap;
        self.len += 1;
        Ok(())
    }

    pub fn as_slice(&self) -> &[u64] {
        &self.caps[..self.len]
    }
}

/// The ledger's budget refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerFull;

/// One bound session (the table's record — plain data, no invariants
/// beyond the table's own).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRec {
    /// The opaque id (the client's handle; monotonic, never reused).
    pub id: u64,
    /// The calling brand the session belongs to (the identity).
    pub brand: u64,
    /// The principal's projection snapshot (the `WHOAMI` surface).
    pub uid: u32,
    pub gid: u32,
    /// The principal's rights-word snapshot (the `RIGHTS` surface —
    /// bound at logon like the projection, never re-read: a session's
    /// ceiling is the fact it was born with).
    pub rights: u32,
    /// The `auto` mode's implicit bind — the eviction candidate class
    /// (an evicted auto session rebinds silently; an explicit logon
    /// session is never dropped for another's sake).
    pub auto_bound: bool,
    /// The last-seen stamp (the eviction's ordering; the shell's
    /// delivery counter — any monotone source works).
    pub last_seen: u64,
    pub ledger: Ledger,
}

/// Why a session-scoped request refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// The id names no live session (retired or never minted).
    NoSuchSession,
    /// The session is live but belongs to another brand.
    ForeignBrand,
    /// The table is at capacity and the bind is not evictable.
    Full,
    /// The id counter ran out (checked — never wrapped: a reused id
    /// would break the never-reuses invariant).
    IdExhausted,
}

/// The bind's answer: the new session's id and slot, plus the dropped
/// session (a re-bind's predecessor or an eviction) — its ledger
/// rides out for the revocation pass.
pub struct Bound {
    pub id: u64,
    pub at: usize,
    pub dropped: Option<SessionRec>,
}

/// The session table. The fields are private — the invariants (one
/// session per brand, unique never-reused ids, every mint in exactly
/// one ledger) live in these methods, not in the caller's discipline.
pub struct SessionTable {
    slots: [Option<SessionRec>; SESSIONS_MAX],
    next_id: u64,
}

impl SessionTable {
    pub const fn new() -> Self {
        Self { slots: [None; SESSIONS_MAX], next_id: 1 }
    }

    /// Binds a fresh session to `brand` (one session per brand: a
    /// re-bind drops the brand's old one — its ledger rides out). At
    /// capacity: an auto-bound bind evicts the stalest auto-bound
    /// session; an explicit bind refuses — a verified session is
    /// never dropped for another's sake. The id is reserved first
    /// (checked, never wrapped), so a refusal damages nothing.
    pub fn bind(
        &mut self,
        brand: u64,
        uid: u32,
        gid: u32,
        rights: u32,
        auto_bound: bool,
        stamp: u64,
    ) -> Result<Bound, SessionError> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(SessionError::IdExhausted)?;
        // The re-bind: the slot is reused, the table never grows.
        if let Some(at) = self.position_brand(brand) {
            let dropped = self.slots[at].take();
            self.slots[at] = Some(SessionRec {
                id,
                brand,
                uid,
                gid,
                rights,
                auto_bound,
                last_seen: stamp,
                ledger: Ledger::EMPTY,
            });
            return Ok(Bound { id, at, dropped });
        }
        // A fresh brand: a free slot, or (auto-bound only) the
        // stalest auto-bound session's slot.
        let (at, dropped) = match self.position_free() {
            Some(at) => (at, None),
            None if auto_bound => {
                let (at, evicted) = self.stalest_auto().ok_or(SessionError::Full)?;
                (at, Some(evicted))
            }
            None => return Err(SessionError::Full),
        };
        self.slots[at] = Some(SessionRec {
            id,
            brand,
            uid,
            gid,
            rights,
            auto_bound,
            last_seen: stamp,
            ledger: Ledger::EMPTY,
        });
        Ok(Bound { id, at, dropped })
    }

    /// The calling brand's session (the identity's lookup).
    pub fn of_brand(&self, brand: u64) -> Option<usize> {
        self.position_brand(brand)
    }

    /// Resolves a session-scoped request: the id must name a live
    /// session **and** the calling brand must own it (the fail-closed
    /// check — knowledge of an id is not authority).
    pub fn resolve(&self, brand: u64, id: u64) -> Result<usize, SessionError> {
        let at = self
            .slots
            .iter()
            .position(|s| matches!(s, Some(rec) if rec.id == id))
            .ok_or(SessionError::NoSuchSession)?;
        match &self.slots[at] {
            Some(rec) if rec.brand == brand => Ok(at),
            Some(_) => Err(SessionError::ForeignBrand),
            None => Err(SessionError::NoSuchSession),
        }
    }

    /// The delivery stamp's update (the eviction's ordering).
    pub fn touch(&mut self, at: usize, stamp: u64) {
        if let Some(rec) = &mut self.slots[at] {
            rec.last_seen = stamp;
        }
    }

    /// The session's ledger (a copy — the table owns its records).
    pub fn ledger(&self, at: usize) -> Ledger {
        self.slots[at].map(|rec| rec.ledger).unwrap_or(Ledger::EMPTY)
    }

    /// Records a mint into the session's ledger.
    pub fn ledger_push(&mut self, at: usize, cap: u64) -> Result<(), LedgerFull> {
        match &mut self.slots[at] {
            Some(rec) => rec.ledger.push(cap),
            None => Err(LedgerFull),
        }
    }

    /// The session's projection (the `WHOAMI` surface).
    pub fn projection(&self, at: usize) -> (u32, u32) {
        match &self.slots[at] {
            Some(rec) => (rec.uid, rec.gid),
            None => (0, 0),
        }
    }

    /// The session's rights word (the `RIGHTS` surface — the logon
    /// snapshot, not a live store read).
    pub fn rights(&self, at: usize) -> u32 {
        match &self.slots[at] {
            Some(rec) => rec.rights,
            None => 0,
        }
    }

    /// Retires the session at `at` — the record (its ledger with it)
    /// rides out for the revocation pass. `None` — the slot was
    /// already free (a resolved index cannot be; fail-closed anyway).
    pub fn retire(&mut self, at: usize) -> Option<SessionRec> {
        self.slots[at].take()
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The live records (the verification surface — the checker and
    /// the tests read, nothing mutates through it).
    pub fn iter_live(&self) -> impl Iterator<Item = &SessionRec> {
        self.slots.iter().filter_map(|s| s.as_ref())
    }

    /// The slot's record by index (the checker's read; `None` past
    /// the table — never a panic).
    pub fn slot(&self, at: usize) -> Option<&SessionRec> {
        if at < SESSIONS_MAX {
            self.slots[at].as_ref()
        } else {
            None
        }
    }

    /// Retires one session of `uid`; the caller repeats until `None`
    /// (each ledger goes to the shell's revocation pass).
    pub fn retire_uid(&mut self, uid: u32) -> Option<SessionRec> {
        let at = self.slots.iter().position(|s| matches!(s, Some(rec) if rec.uid == uid))?;
        self.slots[at].take()
    }

    /// The account's projection changed: its open sessions follow.
    pub fn update_uid(&mut self, uid: u32, gid: u32, rights: u32) {
        for rec in self.slots.iter_mut().flatten().filter(|rec| rec.uid == uid) {
            rec.gid = gid;
            rec.rights = rights;
        }
    }

    /// `uid`'s oldest open session (the login screen's, when programs
    /// log on again under it): its rights and id.
    pub fn of_uid(&self, uid: u64) -> Option<(u32, u64)> {
        self.iter_live().filter(|rec| rec.uid as u64 == uid).min_by_key(|rec| rec.id).map(|rec| (rec.rights, rec.id))
    }

    /// Retires the session `id`, whoever holds it.
    pub fn retire_id(&mut self, id: u64) -> Option<SessionRec> {
        let at = self.slots.iter().position(|s| matches!(s, Some(rec) if rec.id == id))?;
        self.slots[at].take()
    }

    /// The table's invariants: unique ids, one session per brand,
    /// globally unique ledger caps (a minted cap is tracked exactly
    /// once). The model checker and the Kani proofs hold the table to
    /// this after every step.
    pub fn check_invariants(&self) -> bool {
        for (i, a_slot) in self.slots.iter().enumerate() {
            let Some(a) = a_slot else { continue };
            for b in self.slots[(i + 1)..].iter().flatten() {
                if a.id == b.id || a.brand == b.brand {
                    return false;
                }
                for cap in a.ledger.as_slice() {
                    if b.ledger.as_slice().contains(cap) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn position_brand(&self, brand: u64) -> Option<usize> {
        self.slots.iter().position(|s| matches!(s, Some(rec) if rec.brand == brand))
    }

    fn position_free(&self) -> Option<usize> {
        self.slots.iter().position(|s| s.is_none())
    }

    /// The stalest auto-bound session (ties keep the earliest — the
    /// same rule the reference model states).
    fn stalest_auto(&mut self) -> Option<(usize, SessionRec)> {
        let mut best: Option<(usize, u64)> = None;
        for (at, slot) in self.slots.iter().enumerate() {
            if let Some(rec) = slot
                && rec.auto_bound
            {
                best = match best {
                    Some((_, seen)) if seen <= rec.last_seen => best,
                    _ => Some((at, rec.last_seen)),
                };
            }
        }
        best.and_then(|(at, _)| self.slots[at].take().map(|rec| (at, rec)))
    }
}

impl Default for SessionTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn binding_is_one_session_per_brand_and_ids_never_reuse() {
        let mut s = SessionTable::new();
        let a = s.bind(0xAA, 0, 0, 0, false, 1).unwrap();
        let b = s.bind(0xBB, 0, 0, 0, false, 2).unwrap();
        assert_ne!(a.id, b.id);
        assert_eq!(s.len(), 2);
        // A re-bind retires the brand's old session (its ledger rides
        // out for the revocation pass) and mints a new id.
        s.ledger_push(a.at, 0x77).unwrap();
        let a2 = s.bind(0xAA, 0, 0, 0, false, 3).unwrap();
        assert_ne!(a2.id, a.id);
        assert_eq!(a2.dropped.unwrap().ledger.as_slice(), &[0x77], "the old ledger rides out");
        assert_eq!(s.len(), 2, "the old session went away with the rebind");
        assert!(s.check_invariants());
    }

    #[test]
    fn a_foreign_brand_cannot_drive_another_session() {
        let mut s = SessionTable::new();
        let bound = s.bind(0xAA, 0, 0, 0, false, 1).unwrap();
        // The right brand resolves; a foreign brand with the *same id*
        // refuses as foreign — the id is not authority.
        assert!(s.resolve(0xAA, bound.id).is_ok());
        assert_eq!(s.resolve(0xBB, bound.id), Err(SessionError::ForeignBrand));
        // A dead id refuses outright.
        assert_eq!(s.resolve(0xAA, 9999), Err(SessionError::NoSuchSession));
    }

    #[test]
    fn retire_returns_the_record_with_its_ledger() {
        let mut s = SessionTable::new();
        let bound = s.bind(0xAA, 0, 0, 0, false, 1).unwrap();
        s.ledger_push(bound.at, 0x10).unwrap();
        s.ledger_push(bound.at, 0x11).unwrap();
        let retired = s.retire(bound.at).unwrap();
        assert_eq!(retired.ledger.as_slice(), &[0x10, 0x11]);
        assert!(s.is_empty());
        assert_eq!(s.resolve(0xAA, bound.id), Err(SessionError::NoSuchSession));
    }

    #[test]
    fn the_table_refuses_at_capacity_without_dropping_a_verified_session() {
        let mut s = SessionTable::new();
        for brand in 1..=SESSIONS_MAX as u64 {
            assert!(s.bind(brand, 0, 0, 0, false, brand).is_ok(), "brand {brand} binds");
        }
        // A fresh *explicit* bind at capacity: refused, nothing moved.
        assert!(matches!(s.bind(0xFFFF, 0, 0, 0, false, 999), Err(SessionError::Full)));
        assert_eq!(s.len(), SESSIONS_MAX);
        // A rebind never grows the table — it still works at capacity.
        let rebound = s.bind(1, 0, 0, 0, false, 1000).unwrap();
        assert!(s.resolve(1, rebound.id).is_ok());
        assert_eq!(s.len(), SESSIONS_MAX);
    }

    #[test]
    fn an_auto_bind_at_capacity_evicts_the_stalest_auto_session() {
        let mut s = SessionTable::new();
        // Half the table: explicit sessions (never evictable), half:
        // auto-bound with rising stamps.
        let explicit = (SESSIONS_MAX / 2) as u64;
        for brand in 1..=explicit {
            s.bind(brand, 0, 0, 0, false, brand).unwrap();
        }
        for brand in (explicit + 1)..=SESSIONS_MAX as u64 {
            s.bind(brand, 7, 7, 7, true, brand).unwrap();
        }
        // Touch the *first* auto session so it is the stalest again.
        s.touch(explicit as usize, 0);
        let fresh = s.bind(0xF00D, 9, 9, 9, true, 10_000).unwrap();
        assert_eq!(s.len(), SESSIONS_MAX, "the eviction made room");
        // The stalest auto session (brand `explicit + 1`) went — its
        // ledger rode out with it.
        let evicted = fresh.dropped.unwrap();
        assert_eq!(evicted.brand, explicit + 1);
        assert!(evicted.auto_bound);
        assert!(s.of_brand(evicted.brand).is_none());
        // An explicit session survived untouched.
        assert!(s.of_brand(1).is_some());
        assert!(s.check_invariants());
        // An auto bind with *no* auto-bound candidate: refused. (The
        // evicted brand's slot is already gone — the fresh bind took
        // it; the loop retires what is there and rebinds explicit,
        // and the fresh brand's auto session retires first.)
        if let Some(at) = s.of_brand(0xF00D) {
            s.retire(at);
        }
        for brand in (explicit + 1)..=SESSIONS_MAX as u64 {
            if let Some(at) = s.of_brand(brand) {
                s.retire(at);
            }
            s.bind(brand, 0, 0, 0, false, brand).unwrap();
        }
        assert!(matches!(s.bind(0xBEEF, 0, 0, 0, true, 99_999), Err(SessionError::Full)));
    }

    #[test]
    fn the_ledger_budget_is_a_fixed_array() {
        let mut s = SessionTable::new();
        let bound = s.bind(0xAA, 0, 0, 0, false, 1).unwrap();
        for i in 0..LEDGER_MAX {
            assert!(s.ledger_push(bound.at, 0x100 + i as u64).is_ok());
        }
        assert!(s.ledger(bound.at).is_full());
        assert_eq!(s.ledger_push(bound.at, 0x999), Err(LedgerFull));
        assert_eq!(s.ledger(bound.at).as_slice().len(), LEDGER_MAX);
    }
}
