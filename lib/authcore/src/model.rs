//! The reference model and the bounded exhaustive differential check
//! — the crate's primary formal method (runs on stable, in CI, no
//! nightly pin): the model is a direct, obviously-correct spelling of
//! §13's semantics over plain `std` collections; the check drives
//! *every* request sequence up to a bounded length over a small
//! alphabet through both machines and demands agreement on every
//! step's observable (the reply words, the minted cap, the
//! revocation multiset) plus agreement on the full live-state
//! projection at the sequence's end, and holds the impl to its
//! invariants (`SessionTable::check_invariants`).
//!
//! The bounds the enumeration cannot reach (eviction at 64 sessions,
//! the 16-mint budget) are covered by the targeted scenario tests in
//! `fsm.rs`/`session.rs`; the Kani harnesses in `proofs.rs` add the
//! symbolic-input proofs.

extern crate std;

use std::vec::Vec;

use authabi::{
    Request, AUTH_E_BAD_OPCODE, AUTH_E_BAD_SESSION, AUTH_E_BOUNDS, AUTH_E_NO_MEMORY,
    AUTH_E_NO_SESSION, AUTH_E_REFUSED, AUTH_OK, AUTH_OP_BUNDLE_CAP, AUTH_OP_LOGOFF,
    AUTH_OP_LOGON, AUTH_OP_RIGHTS, AUTH_OP_WHOAMI, AUTH_RIGHTS_ALL, VOID_CAP,
};

use crate::{AuthCore, Credential, Env, FixedStore, Mode, Outcome, LEDGER_MAX, SESSIONS_MAX};

/// The fixture: one credential-less admin (`admin`, 0/0), one frozen
/// source — both machines run on exactly this world.
const SOURCE: u64 = 0x10;

/// The gate's model (the fixture's shape).
fn m_logon(name: Option<&[u8]>) -> Result<(u32, u32, u32), u64> {
    match name {
        None | Some(b"") | Some(b"admin") => Ok((0, 0, AUTH_RIGHTS_ALL as u32)),
        Some(_) => Err(AUTH_E_REFUSED),
    }
}

/// The model's observable — the impl's `Outcome` maps onto this.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MOut {
    Mint { tag: u64, src_cap: u64, brand: u64 },
    Reply { tag: u64, status: u64, word0: u64, word1: u64, minted: Option<u64>, revoked: Vec<u64> },
}

#[derive(Clone, Debug)]
struct MSession {
    id: u64,
    brand: u64,
    uid: u32,
    gid: u32,
    rights: u32,
    auto_bound: bool,
    last_seen: u64,
    ledger: Vec<u64>,
}

/// The reference model: sessions as an association list, the ids a
/// checked counter, the eviction the stalest auto-bound session —
/// §13's semantics stated directly, in a different style than the
/// impl (a `Vec`, no slots, no bounds types).
#[derive(Clone)]
struct MCore {
    mode: Mode,
    sources: Vec<u64>,
    sessions: Vec<MSession>,
    next_id: u64,
    pending: Option<(u64, usize)>, // (tag, session index)
}

impl MCore {
    fn new(mode: Mode, sources: &[u64]) -> Self {
        Self { mode, sources: sources.to_vec(), sessions: Vec::new(), next_id: 1, pending: None }
    }

    fn err(tag: u64, status: u64) -> MOut {
        MOut::Reply { tag, status, word0: 0, word1: 0, minted: None, revoked: Vec::new() }
    }

    fn bind(
        &mut self,
        brand: u64,
        uid: u32,
        gid: u32,
        rights: u32,
        auto_bound: bool,
        stamp: u64,
    ) -> Result<(u64, Vec<u64>), u64> {
        // The id first — checked, never wrapped (the impl's rule).
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(AUTH_E_NO_MEMORY)?;
        if let Some(at) = self.sessions.iter().position(|s| s.brand == brand) {
            let old = self.sessions.remove(at);
            self.sessions.push(MSession {
                id,
                brand,
                uid,
                gid,
                rights,
                auto_bound,
                last_seen: stamp,
                ledger: Vec::new(),
            });
            return Ok((id, old.ledger));
        }
        let dropped = if self.sessions.len() >= SESSIONS_MAX {
            if !auto_bound {
                return Err(AUTH_E_NO_MEMORY);
            }
            // The stalest auto-bound session (ties keep the earliest).
            let best = self
                .sessions
                .iter()
                .enumerate()
                .filter(|(_, s)| s.auto_bound)
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(at, _)| at);
            match best {
                Some(at) => self.sessions.remove(at).ledger,
                None => return Err(AUTH_E_NO_MEMORY),
            }
        } else {
            Vec::new()
        };
        self.sessions.push(MSession {
            id,
            brand,
            uid,
            gid,
            rights,
            auto_bound,
            last_seen: stamp,
            ledger: Vec::new(),
        });
        Ok((id, dropped))
    }

    fn accept(&mut self, req: Request, stamp: u64) -> MOut {
        if req.validate().is_err() {
            return Self::err(req.tag, AUTH_E_BAD_OPCODE);
        }
        // A pending mint dies before the next request (the impl's
        // fail-closed rule).
        self.pending = None;
        match req.opcode {
            AUTH_OP_LOGON => {
                let mut name_buf = [0u8; 16];
                let name = match authabi::words_to_name_into(req.name.0, req.name.1, &mut name_buf)
                {
                    Some(0) => None,
                    Some(len) => Some(&name_buf[..len]),
                    None => return Self::err(req.tag, AUTH_E_REFUSED),
                };
                let (uid, gid, rights) = match m_logon(name) {
                    Ok(p) => p,
                    Err(code) => return Self::err(req.tag, code),
                };
                match self.bind(req.brand, uid, gid, rights, false, stamp) {
                    Ok((id, dropped)) => MOut::Reply {
                        tag: req.tag,
                        status: AUTH_OK,
                        word0: id,
                        word1: self.sources.len() as u64,
                        minted: None,
                        revoked: dropped,
                    },
                    Err(code) => Self::err(req.tag, code),
                }
            }
            AUTH_OP_BUNDLE_CAP => {
                let at = match self.sessions.iter().position(|s| s.id == req.arg) {
                    Some(at) if self.sessions[at].brand == req.brand => at,
                    _ => return Self::err(req.tag, AUTH_E_BAD_SESSION),
                };
                let index = usize::try_from(req.index).unwrap_or(usize::MAX);
                if index >= self.sources.len() {
                    return Self::err(req.tag, AUTH_E_BOUNDS);
                }
                if self.sessions[at].ledger.len() >= LEDGER_MAX {
                    return Self::err(req.tag, AUTH_E_NO_MEMORY);
                }
                self.pending = Some((req.tag, at));
                MOut::Mint { tag: req.tag, src_cap: self.sources[index], brand: req.brand }
            }
            AUTH_OP_LOGOFF => {
                let at = match self.sessions.iter().position(|s| s.id == req.arg) {
                    Some(at) if self.sessions[at].brand == req.brand => at,
                    _ => return Self::err(req.tag, AUTH_E_BAD_SESSION),
                };
                let old = self.sessions.remove(at);
                MOut::Reply {
                    tag: req.tag,
                    status: AUTH_OK,
                    word0: 0,
                    word1: 0,
                    minted: None,
                    revoked: old.ledger,
                }
            }
            AUTH_OP_WHOAMI => {
                if let Some(at) = self.sessions.iter().position(|s| s.brand == req.brand) {
                    self.sessions[at].last_seen = stamp;
                    let s = &self.sessions[at];
                    MOut::Reply {
                        tag: req.tag,
                        status: AUTH_OK,
                        word0: s.uid as u64,
                        word1: s.gid as u64,
                        minted: None,
                        revoked: Vec::new(),
                    }
                } else {
                    match self.mode {
                        Mode::Auto => match self.bind(
                            req.brand,
                            0,
                            0,
                            AUTH_RIGHTS_ALL as u32,
                            true,
                            stamp,
                        ) {
                            Ok(_) => {
                                let s = self.sessions.iter().find(|s| s.brand == req.brand).unwrap();
                                MOut::Reply {
                                    tag: req.tag,
                                    status: AUTH_OK,
                                    word0: s.uid as u64,
                                    word1: s.gid as u64,
                                    minted: None,
                                    revoked: Vec::new(),
                                }
                            }
                            Err(code) => Self::err(req.tag, code),
                        },
                        Mode::Logon => Self::err(req.tag, AUTH_E_NO_SESSION),
                    }
                }
            }
            AUTH_OP_RIGHTS => {
                // `WHOAMI`'s exact shape with the mask word (the impl's
                // shared `session_for_read`; the model spells both
                // bodies out — a *different style* is the point of a
                // reference model).
                if let Some(at) = self.sessions.iter().position(|s| s.brand == req.brand) {
                    self.sessions[at].last_seen = stamp;
                    MOut::Reply {
                        tag: req.tag,
                        status: AUTH_OK,
                        word0: self.sessions[at].rights as u64,
                        word1: 0,
                        minted: None,
                        revoked: Vec::new(),
                    }
                } else {
                    match self.mode {
                        Mode::Auto => match self.bind(
                            req.brand,
                            0,
                            0,
                            AUTH_RIGHTS_ALL as u32,
                            true,
                            stamp,
                        ) {
                            Ok(_) => {
                                let s = self.sessions.iter().find(|s| s.brand == req.brand).unwrap();
                                MOut::Reply {
                                    tag: req.tag,
                                    status: AUTH_OK,
                                    word0: s.rights as u64,
                                    word1: 0,
                                    minted: None,
                                    revoked: Vec::new(),
                                }
                            }
                            Err(code) => Self::err(req.tag, code),
                        },
                        Mode::Logon => Self::err(req.tag, AUTH_E_NO_SESSION),
                    }
                }
            }
            _ => Self::err(req.tag, AUTH_E_BAD_OPCODE),
        }
    }

    fn resume(&mut self, minted: Result<u64, u64>) -> MOut {
        let Some((tag, at)) = self.pending.take() else {
            return Self::err(0, AUTH_E_REFUSED);
        };
        match minted {
            Ok(cap) => {
                // The budget was checked before the mint (the impl's
                // rule); a push failure is the impl's fail-closed
                // path — the model never takes it.
                self.sessions[at].ledger.push(cap);
                MOut::Reply {
                    tag,
                    status: AUTH_OK,
                    word0: self.sources.len() as u64,
                    word1: 0,
                    minted: Some(cap),
                    revoked: Vec::new(),
                }
            }
            Err(_) => Self::err(tag, AUTH_E_REFUSED),
        }
    }

    /// The live-state projection (sorted by id — the slot order is
    /// not the model's business).
    fn projection(&self) -> Vec<(u64, u64, u32, u32, u32, bool, Vec<u64>)> {
        let mut v: Vec<_> = self
            .sessions
            .iter()
            .map(|s| (s.id, s.brand, s.uid, s.gid, s.rights, s.auto_bound, s.ledger.clone()))
            .collect();
        v.sort_by_key(|t| t.0);
        v
    }
}

/// The impl's observable.
fn observe(out: &Outcome) -> MOut {
    match out {
        Outcome::Mint { tag, src_cap, brand } => {
            MOut::Mint { tag: *tag, src_cap: *src_cap, brand: *brand }
        }
        Outcome::Reply { reply, minted, revocations } => MOut::Reply {
            tag: reply.tag,
            status: reply.status,
            word0: reply.word0,
            word1: reply.word1,
            minted: *minted,
            revoked: revocations.as_ref().map(|l| l.as_slice().to_vec()).unwrap_or_default(),
        },
    }
}

fn observe_state(core: &AuthCore<FixedStore>) -> Vec<(u64, u64, u32, u32, u32, bool, Vec<u64>)> {
    let mut v: Vec<_> = core
        .sessions()
        .iter_live()
        .map(|r| {
            (r.id, r.brand, r.uid, r.gid, r.rights, r.auto_bound, r.ledger.as_slice().to_vec())
        })
        .collect();
    v.sort_by_key(|t| t.0);
    v
}

/// One enumerated step's input.
#[derive(Clone, Copy, Debug)]
struct Step {
    opcode: u64,
    brand: u64,
    /// `BUNDLE_CAP`/`LOGOFF`: the session id; `LOGON`: the credential
    /// cap (always void in the enumeration — the credential paths are
    /// the gate's own suite).
    arg: u64,
    index: u64,
    /// `LOGON`'s inline name: empty, or a name no principal holds.
    named: bool,
}

impl Step {
    fn request(self, tag: u64) -> Request {
        let name = if self.named {
            authabi::name_to_words("nobody").unwrap()
        } else {
            (0, 0)
        };
        Request { opcode: self.opcode, tag, name, arg: self.arg, index: self.index, brand: self.brand }
    }
}

/// Drives one sequence through both machines: every step must agree
/// on the observable, the impl must hold its invariants, and the
/// full live-state projections must agree at the end.
fn check_sequence(steps: &[Step], mint_ok: bool) {
    let mut impl_core = AuthCore::new(
        FixedStore::single_admin(b"admin", 0, 0, AUTH_RIGHTS_ALL as u32, None).unwrap(),
        Mode::Auto,
        &[SOURCE],
    )
    .unwrap();
    let mut model = MCore::new(Mode::Auto, &[SOURCE]);
    let mut cap: u64 = 0x100;
    for (at, step) in steps.iter().enumerate() {
        let tag = at as u64 + 1;
        let stamp = at as u64 + 1;
        let req = step.request(tag);
        let io = impl_core.accept(req, Env { credential: Credential::None, stamp });
        let mo = model.accept(req, stamp);
        assert_eq!(observe(&io), mo, "step {at} disagrees: {io:?} vs {mo:?}");
        assert!(impl_core.sessions().check_invariants(), "invariants broke at step {at}");
        // Complete a requested mint identically on both sides.
        if matches!(io, Outcome::Mint { .. }) {
            let verdict = if mint_ok { Ok(cap) } else { Err(0x1FF) };
            let io2 = impl_core.resume(verdict);
            let mo2 = model.resume(verdict);
            assert_eq!(observe(&io2), mo2, "mint completion at step {at} disagrees");
            assert!(impl_core.sessions().check_invariants());
            if mint_ok {
                cap += 1;
            }
        }
    }
    assert_eq!(
        observe_state(&impl_core),
        model.projection(),
        "the live states diverged: {steps:?}"
    );
}

/// The alphabet: every opcode (including an unknown one), three
/// brands, four session ids (0 = never issued, 9 = never issued),
/// three indices, two name shapes.
const OPS: [u64; 6] = [
    AUTH_OP_LOGON,
    AUTH_OP_BUNDLE_CAP,
    AUTH_OP_LOGOFF,
    AUTH_OP_WHOAMI,
    AUTH_OP_RIGHTS,
    9,
];
const BRANDS: [u64; 3] = [0xAA, 0xBB, 0xCC];
const IDS: [u64; 4] = [0, 1, 2, 9];
const IDXS: [u64; 3] = [0, 1, 9];

fn step_of(op_at: usize, brand_at: usize, id_at: usize, idx_at: usize, named: bool) -> Step {
    let opcode = OPS[op_at];
    Step {
        opcode,
        brand: BRANDS[brand_at],
        arg: match opcode {
            AUTH_OP_BUNDLE_CAP | AUTH_OP_LOGOFF => IDS[id_at],
            _ => VOID_CAP,
        },
        index: IDXS[idx_at],
        named,
    }
}

/// Exhaustively: every sequence of exactly `DEPTH` steps from the
/// full alphabet, mints always succeeding.
fn enumerate<const DEPTH: usize>(with_names: bool, mint_ok: bool) -> usize {
    let mut count = 0usize;
    let mut seq = [Step { opcode: 0, brand: 0, arg: 0, index: 0, named: false }; DEPTH];
    for op0 in 0..OPS.len() {
        for b0 in 0..BRANDS.len() {
            for i0 in 0..IDS.len() {
                for x0 in 0..IDXS.len() {
                    let s0 = step_of(op0, b0, i0, x0, with_names && op0 == 0);
                    seq[0] = s0;
                    if DEPTH == 1 {
                        check_sequence(&seq, mint_ok);
                        count += 1;
                        continue;
                    }
                    for op1 in 0..OPS.len() {
                        for b1 in 0..BRANDS.len() {
                            for i1 in 0..IDS.len() {
                                for x1 in 0..IDXS.len() {
                                    let s1 = step_of(op1, b1, i1, x1, with_names && op1 == 0);
                                    seq[1] = s1;
                                    if DEPTH == 2 {
                                        check_sequence(&seq, mint_ok);
                                        count += 1;
                                        continue;
                                    }
                                    for op2 in 0..OPS.len() {
                                        for b2 in 0..BRANDS.len() {
                                            for i2 in 0..IDS.len() {
                                                for x2 in 0..IDXS.len() {
                                                    seq[2] = step_of(op2, b2, i2, x2, false);
                                                    check_sequence(&seq, mint_ok);
                                                    count += 1;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    count
}

#[test]
#[cfg_attr(miri, ignore)] // the enumeration runs natively (and in release); Miri takes the curated slice below
fn every_two_step_sequence_agrees_with_the_model() {
    let count = enumerate::<2>(true, true);
    assert_eq!(count, 6 * 3 * 4 * 3 * 6 * 3 * 4 * 3, "the alphabet narrowed");
}

#[test]
#[cfg_attr(miri, ignore)]
fn every_two_step_sequence_agrees_with_failed_mints() {
    let count = enumerate::<2>(false, false);
    assert!(count > 0);
}

#[test]
#[cfg_attr(miri, ignore)]
fn every_three_step_sequence_over_the_small_alphabet_agrees() {
    // A narrowed alphabet (no unknown opcode, two brands, ids 0..2,
    // indices 0..1) at depth 3 — the three-step interaction classes
    // (logon → mint → logoff, the foreign-brand drive, the re-bind).
    const OPS3: [u64; 5] = [
        AUTH_OP_LOGON,
        AUTH_OP_BUNDLE_CAP,
        AUTH_OP_LOGOFF,
        AUTH_OP_WHOAMI,
        AUTH_OP_RIGHTS,
    ];
    const BRANDS2: [u64; 2] = [0xAA, 0xBB];
    const IDS3: [u64; 3] = [0, 1, 2];
    const IDXS2: [u64; 2] = [0, 1];
    let mut count = 0usize;
    let mut seq = [Step { opcode: 0, brand: 0, arg: 0, index: 0, named: false }; 3];
    for &op0 in &OPS3 {
        for &b0 in &BRANDS2 {
            for &id0 in &IDS3 {
                for &x0 in &IDXS2 {
                    seq[0] = Step {
                        opcode: op0,
                        brand: b0,
                        arg: match op0 {
                            AUTH_OP_BUNDLE_CAP | AUTH_OP_LOGOFF => id0,
                            _ => VOID_CAP,
                        },
                        index: x0,
                        named: false,
                    };
                    for &op1 in &OPS3 {
                        for &b1 in &BRANDS2 {
                            for &id1 in &IDS3 {
                                for &x1 in &IDXS2 {
                                    seq[1] = Step {
                                        opcode: op1,
                                        brand: b1,
                                        arg: match op1 {
                                            AUTH_OP_BUNDLE_CAP | AUTH_OP_LOGOFF => id1,
                                            _ => VOID_CAP,
                                        },
                                        index: x1,
                                        named: false,
                                    };
                                    for &op2 in &OPS3 {
                                        for &b2 in &BRANDS2 {
                                            for &id2 in &IDS3 {
                                                for &x2 in &IDXS2 {
                                                    seq[2] = Step {
                                                        opcode: op2,
                                                        brand: b2,
                                                        arg: match op2 {
                                                            AUTH_OP_BUNDLE_CAP
                                                            | AUTH_OP_LOGOFF => id2,
                                                            _ => VOID_CAP,
                                                        },
                                                        index: x2,
                                                        named: false,
                                                    };
                                                    check_sequence(&seq, true);
                                                    count += 1;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 5 * 2 * 3 * 2 * 5 * 2 * 3 * 2 * 5 * 2 * 3 * 2, "the alphabet narrowed");
}

/// The full alphabet at depth 3 (~10M sequences — the RIGHTS op
/// joined the alphabet) — release-mode / CI-large material; run
/// explicitly: `cargo test -p authcore --release -- --ignored`
#[test]
#[ignore]
fn every_three_step_sequence_over_the_full_alphabet_agrees() {
    let count = enumerate::<3>(false, true);
    assert_eq!(count, 216 * 216 * 216, "the alphabet narrowed");
}

/// The curated slice Miri runs (the UB check needs representativity,
/// not the sweep — the sweep runs natively and in release): the
/// logon→mint→logoff arc, the foreign-brand drive, the re-logon, the
/// unknown opcode, the bounds refusal, the failed mint.
#[test]
fn a_curated_slice_agrees_with_the_model() {
    let arc = [
        Step { opcode: AUTH_OP_LOGON, brand: 0xAA, arg: VOID_CAP, index: 0, named: false },
        Step { opcode: AUTH_OP_BUNDLE_CAP, brand: 0xAA, arg: 1, index: 0, named: false },
        Step { opcode: AUTH_OP_BUNDLE_CAP, brand: 0xAA, arg: 1, index: 1, named: false },
        Step { opcode: AUTH_OP_BUNDLE_CAP, brand: 0xAA, arg: 1, index: 0, named: false },
        Step { opcode: AUTH_OP_LOGOFF, brand: 0xAA, arg: 1, index: 0, named: false },
    ];
    check_sequence(&arc, true);
    let foreign = [
        Step { opcode: AUTH_OP_LOGON, brand: 0xAA, arg: VOID_CAP, index: 0, named: false },
        Step { opcode: AUTH_OP_BUNDLE_CAP, brand: 0xBB, arg: 1, index: 0, named: false },
        Step { opcode: AUTH_OP_WHOAMI, brand: 0xBB, arg: 0, index: 0, named: false },
        Step { opcode: AUTH_OP_BUNDLE_CAP, brand: 0xCC, arg: 9, index: 9, named: false },
        Step { opcode: 9, brand: 0xAA, arg: 0, index: 0, named: false },
        Step { opcode: AUTH_OP_LOGON, brand: 0xAA, arg: VOID_CAP, index: 0, named: true },
        Step { opcode: AUTH_OP_BUNDLE_CAP, brand: 0xAA, arg: 2, index: 0, named: false },
    ];
    check_sequence(&foreign, true);
    check_sequence(&foreign, false);
}
