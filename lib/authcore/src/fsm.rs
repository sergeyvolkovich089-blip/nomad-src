//! The dispatcher: one pure function per phase. [`AuthCore::accept`]
//! decides from the request and the shell-prefetched [`Env`]; a
//! `BUNDLE_CAP` whose budget has room returns [`Outcome::Mint`] — the
//! shell performs the mint and [`AuthCore::resume`] decides from the
//! kernel's verdict. No other state crosses the seam: the shell never
//! touches the tables, the core never touches the kernel.

use authabi::{
    Reply, Request, AUTH_E_BAD_OPCODE, AUTH_E_BAD_SESSION, AUTH_E_BOUNDS,
    AUTH_E_NO_MEMORY, AUTH_E_NO_SESSION, AUTH_E_REFUSED, AUTH_OP_BUNDLE_CAP, AUTH_OP_LOGOFF,
    AUTH_OP_LOGON, AUTH_OP_RIGHTS, AUTH_OP_SESSION_LIVE, AUTH_OP_USER_RIGHTS, AUTH_OP_WHOAMI, VOID_CAP,
};

use crate::gate::Gate;
use crate::session::{Ledger, SessionError, SessionRec, SessionTable};
use crate::{Mode, NAME_PAD, SOURCES_MAX};

/// The `LOGON` credential as the shell prefetched it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credential<'a> {
    /// A void cap (or a non-`LOGON` request): no credential presented.
    None,
    /// The frame's NUL-trimmed head (≤ `CRED_MAX` + 1 bytes — a
    /// longer presented secret can never match the store's budget and
    /// refuses in the gate).
    Bytes(&'a [u8]),
    /// A lying credential cap (not a frame, unmappable): the logon
    /// never proceeds on a half-read secret — the shape refusal.
    Unreadable,
}

/// The shell's prefetch: everything a request's decision needs that
/// lives outside this crate.
#[derive(Clone, Copy)]
pub struct Env<'a> {
    pub credential: Credential<'a>,
    /// The delivery stamp (the shell's monotone request counter — the
    /// eviction's ordering; any monotone source works, wrapping is
    /// tolerated: a wrap only glitches one eviction's ordering).
    pub stamp: u64,
}

/// One pending mint (the two-phase `BUNDLE_CAP`): the slot of the
/// session the mint belongs to and the reply's tag.
struct Pending {
    at: usize,
    tag: u64,
}

/// One request's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The reply is complete: the words and (for `BUNDLE_CAP`) the
    /// minted cap ride the wire; the ledger rides out for the shell's
    /// best-effort revocation pass.
    Reply {
        reply: Reply,
        minted: Option<u64>,
        revocations: Option<Ledger>,
    },
    /// Mint one bundle cap (`BUNDLE_CAP`): `src_cap` from the frozen
    /// boot list, `brand` the caller's own (the downstream server's
    /// per-brand isolation sees the session). The shell calls
    /// [`AuthCore::resume`] with the kernel's verdict before the next
    /// `accept`.
    Mint {
        tag: u64,
        src_cap: u64,
        brand: u64,
    },
}

/// The frozen source list's overflow — the boot refusal (the shell
/// never serves a bundle it cannot name).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourcesTooLong;

/// The auth server's decision core: the gate, the sessions, the mode,
/// the frozen bundle sources.
pub struct AuthCore<G: Gate> {
    gate: G,
    sessions: SessionTable,
    mode: Mode,
    sources: [u64; SOURCES_MAX],
    sources_len: usize,
    pending: Option<Pending>,
}

impl<G: Gate> AuthCore<G> {
    /// Freezes the boot source list — the bundle's bound: `LOGON`'s
    /// reported length and `BUNDLE_CAP`'s bounds check are this one
    /// fact, and a mint can never pollute it (the shell walks it
    /// once, at boot). More than [`SOURCES_MAX`] sources is a boot
    /// refusal.
    pub fn new(gate: G, mode: Mode, sources: &[u64]) -> Result<Self, SourcesTooLong> {
        if sources.len() > SOURCES_MAX {
            return Err(SourcesTooLong);
        }
        let mut frozen = [VOID_CAP; SOURCES_MAX];
        frozen[..sources.len()].copy_from_slice(sources);
        Ok(Self {
            gate,
            sessions: SessionTable::new(),
            mode,
            sources: frozen,
            sources_len: sources.len(),
            pending: None,
        })
    }

    /// The bundle's bound (the reply's `bundle_len` word).
    pub const fn sources_len(&self) -> usize {
        self.sources_len
    }

    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// The session table (the verification surface — read-only).
    pub const fn sessions(&self) -> &SessionTable {
        &self.sessions
    }

    /// Retires one session of `uid` (the account was locked, removed or
    /// given a new password); repeat until `None`.
    pub fn retire_uid(&mut self, uid: u32) -> Option<SessionRec> {
        self.sessions.retire_uid(uid)
    }

    /// Retires the session `id` (an administrator ended it).
    pub fn retire_id(&mut self, id: u64) -> Option<SessionRec> {
        self.sessions.retire_id(id)
    }

    /// Retires the session of `brand` (its client is gone).
    pub fn retire_brand(&mut self, brand: u64) -> Option<SessionRec> {
        let at = self.sessions.of_brand(brand)?;
        self.sessions.retire(at)
    }

    /// `uid`'s gid or rights changed: its open sessions follow.
    pub fn update_uid(&mut self, uid: u32, gid: u32, rights: u32) {
        self.sessions.update_uid(uid, gid, rights);
    }

    /// A request's first phase.
    pub fn accept(&mut self, req: Request, env: Env) -> Outcome {
        if req.validate().is_err() {
            return self.err(req.tag, AUTH_E_BAD_OPCODE);
        }
        // A pending mint must complete before the next request (the
        // shell's contract — nothing interleaves with a mint). A
        // stray `accept` fails closed: the stale mint is dropped
        // (it was never performed — there is nothing to track).
        self.pending = None;
        match req.opcode {
            AUTH_OP_LOGON => self.logon(req, env),
            AUTH_OP_BUNDLE_CAP => self.bundle_cap(req),
            AUTH_OP_LOGOFF => self.logoff(req),
            AUTH_OP_WHOAMI => self.whoami(req, env),
            AUTH_OP_RIGHTS => self.rights(req, env),
            AUTH_OP_USER_RIGHTS => self.user_rights(req),
            AUTH_OP_SESSION_LIVE => self.session_live(req),
            _ => self.err(req.tag, AUTH_E_BAD_OPCODE),
        }
    }

    /// The mint's completion (only after an [`Outcome::Mint`]).
    pub fn resume(&mut self, minted: Result<u64, u64>) -> Outcome {
        let Some(pending) = self.pending.take() else {
            // A stray resume (the shell's contract violated): the
            // fail-closed answer — a tag-0 refusal, never a panic.
            return self.err(0, AUTH_E_REFUSED);
        };
        match minted {
            Ok(cap) => match self.sessions.ledger_push(pending.at, cap) {
                Ok(()) => Outcome::Reply {
                    reply: Reply::bundle_cap(pending.tag, self.sources_len as u64),
                    minted: Some(cap),
                    revocations: None,
                },
                // The budget cannot be full here (checked before the
                // mint was requested; nothing interleaves) — but if
                // it ever is, the cap rides out for revocation
                // instead of into an untracked client's hands.
                Err(_) => {
                    let mut revocations = Ledger::EMPTY;
                    let _ = revocations.push(cap);
                    Outcome::Reply {
                        reply: Reply::err(pending.tag, AUTH_E_REFUSED),
                        minted: None,
                        revocations: Some(revocations),
                    }
                }
            },
            Err(_) => Outcome::Reply {
                reply: Reply::err(pending.tag, AUTH_E_REFUSED),
                minted: None,
                revocations: None,
            },
        }
    }

    /// `LOGON`: verify against the gate, bind the session (a re-logon
    /// drops the old one — its ledger is revoked first), report the
    /// bundle's length.
    fn logon(&mut self, req: Request, env: Env) -> Outcome {
        // The inline name: empty (a NUL in the first byte) = the
        // default principal (the BETA single-user shape). Matched by
        // bytes — a garbage name refuses, it never degrades.
        let mut name_buf = [0u8; NAME_PAD];
        let name = match authabi::words_to_name_into(req.name.0, req.name.1, &mut name_buf) {
            Some(0) => None,
            Some(len) => Some(&name_buf[..len]),
            // Unreachable with the padded buffer (the packed form is
            // 16 bytes) — fail-closed regardless.
            None => return self.err(req.tag, AUTH_E_REFUSED),
        };
        let credential = match env.credential {
            Credential::None => None,
            Credential::Bytes(bytes) => Some(bytes),
            // A lying credential cap: the logon never proceeds on a
            // half-read secret (the shape refusal, not a credential
            // verdict).
            Credential::Unreadable => return self.err(req.tag, AUTH_E_REFUSED),
        };
        let projection = match self.gate.logon(name, credential) {
            Ok(projection) => projection,
            Err(e) => return self.err(req.tag, e.code()),
        };
        match self.sessions.bind(
            req.brand,
            projection.uid,
            projection.gid,
            projection.rights,
            false,
            env.stamp,
        ) {
            Ok(bound) => Outcome::Reply {
                reply: Reply::logged_in(req.tag, bound.id, self.sources_len as u64),
                minted: None,
                revocations: bound.dropped.map(|rec| rec.ledger),
            },
            Err(SessionError::Full | SessionError::IdExhausted) => {
                self.err(req.tag, AUTH_E_NO_MEMORY)
            }
            // A bind's other errors cannot arise (the id was checked,
            // a rebind never resolves foreign) — the wildcard keeps
            // the match honest.
            Err(_) => self.err(req.tag, AUTH_E_NO_MEMORY),
        }
    }

    /// `BUNDLE_CAP`: resolve the session against the calling brand,
    /// check the budget, request the mint from the frozen source.
    fn bundle_cap(&mut self, req: Request) -> Outcome {
        let at = match self.sessions.resolve(req.brand, req.arg) {
            Ok(at) => at,
            Err(_) => return self.err(req.tag, AUTH_E_BAD_SESSION),
        };
        // Total on every target (a 32-bit host truncates into a
        // guaranteed-out-of-bounds word — the same stable refusal).
        let index = usize::try_from(req.index).unwrap_or(usize::MAX);
        if index >= self.sources_len {
            return self.err(req.tag, AUTH_E_BOUNDS);
        }
        // The per-session mint budget: refuse *before* the mint —
        // the kernel never sees a cap the core cannot track.
        if self.sessions.ledger(at).is_full() {
            return self.err(req.tag, AUTH_E_NO_MEMORY);
        }
        let src_cap = self.sources[index];
        self.pending = Some(Pending { at, tag: req.tag });
        Outcome::Mint { tag: req.tag, src_cap, brand: req.brand }
    }

    /// `LOGOFF`: resolve, retire, hand the ledger to the shell. The
    /// reply is plain OK — the session id dies with the session (a
    /// retired id never resolves again: the counter never reuses a
    /// value).
    fn logoff(&mut self, req: Request) -> Outcome {
        let at = match self.sessions.resolve(req.brand, req.arg) {
            Ok(at) => at,
            Err(_) => return self.err(req.tag, AUTH_E_BAD_SESSION),
        };
        let revocations = self.sessions.retire(at).map(|rec| rec.ledger);
        Outcome::Reply { reply: Reply::accepted(req.tag), minted: None, revocations }
    }

    /// The session a brand-scoped read (`WHOAMI`, `RIGHTS`) runs
    /// against: the calling brand's own session — touched; an unknown
    /// brand auto-binds in `auto` (an eviction's ledger rides the
    /// early reply out), refuses in `logon`. `reply_of` builds the
    /// op's success shape from the same projection words, so the two
    /// reads cannot drift (the model checker holds them to it).
    fn session_for_read(
        &mut self,
        tag: u64,
        brand: u64,
        stamp: u64,
        reply_of: fn(u64, u32, u32, u32) -> Reply,
    ) -> Result<usize, Outcome> {
        match self.sessions.of_brand(brand) {
            Some(at) => {
                self.sessions.touch(at, stamp);
                Ok(at)
            }
            None => match self.mode {
                Mode::Auto => {
                    let projection = match self.gate.default_projection() {
                        Ok(projection) => projection,
                        Err(_) => return Err(self.err(tag, AUTH_E_REFUSED)),
                    };
                    match self.sessions.bind(
                        brand,
                        projection.uid,
                        projection.gid,
                        projection.rights,
                        true,
                        stamp,
                    ) {
                        Ok(bound) => {
                            // An eviction's ledger rides the read's
                            // reply (the shell revokes best-effort).
                            if let Some(rec) = bound.dropped {
                                return Err(Outcome::Reply {
                                    reply: reply_of(
                                        tag,
                                        projection.uid,
                                        projection.gid,
                                        projection.rights,
                                    ),
                                    minted: None,
                                    revocations: Some(rec.ledger),
                                });
                            }
                            Ok(bound.at)
                        }
                        Err(SessionError::Full | SessionError::IdExhausted) => {
                            Err(self.err(tag, AUTH_E_NO_MEMORY))
                        }
                        Err(_) => Err(self.err(tag, AUTH_E_NO_MEMORY)),
                    }
                }
                Mode::Logon => Err(self.err(tag, AUTH_E_NO_SESSION)),
            },
        }
    }

    /// `WHOAMI`: the calling brand's principal projection. The auto
    /// mode binds an unknown brand to the gate's default principal
    /// (the BETA single-user shape); the logon mode demands a
    /// verified `LOGON` first.
    fn whoami(&mut self, req: Request, env: Env) -> Outcome {
        match self.session_for_read(req.tag, req.brand, env.stamp, |tag, uid, gid, _| {
            Reply::identity(tag, uid as u64, gid as u64)
        }) {
            Ok(at) => {
                let (uid, gid) = self.sessions.projection(at);
                Outcome::Reply {
                    reply: Reply::identity(req.tag, uid as u64, gid as u64),
                    minted: None,
                    revocations: None,
                }
            }
            Err(early) => early,
        }
    }

    /// `RIGHTS` (2026-11-15): the session's principal rights mask —
    /// `WHOAMI`'s exact session shape (the same auto-bind, the same
    /// eviction, the same logon-mode refusal), the projection's third
    /// word. The session owner reads its ceiling here; the bits'
    /// meanings live with the consumers (the application manager's
    /// service dictionary).
    fn rights(&mut self, req: Request, env: Env) -> Outcome {
        match self.session_for_read(req.tag, req.brand, env.stamp, |tag, _, _, rights| {
            Reply::rights(tag, rights as u64)
        }) {
            Ok(at) => {
                let rights = self.sessions.rights(at);
                Outcome::Reply {
                    reply: Reply::rights(req.tag, rights as u64),
                    minted: None,
                    revocations: None,
                }
            }
            Err(early) => early,
        }
    }

    /// `USER_RIGHTS`: the rights of a user with an open session. A read:
    /// it never binds one.
    fn user_rights(&self, req: Request) -> Outcome {
        match self.sessions.of_uid(req.arg) {
            Some((rights, id)) => Outcome::Reply {
                reply: Reply { word1: id, ..Reply::rights(req.tag, rights as u64) },
                minted: None,
                revocations: None,
            },
            None => self.err(req.tag, AUTH_E_NO_SESSION),
        }
    }

    fn session_live(&self, req: Request) -> Outcome {
        if let Some(rec) = self.sessions.iter_live().find(|rec| rec.id == req.arg) {
            Outcome::Reply { reply: Reply::rights(req.tag, rec.rights as u64), minted: None, revocations: None }
        } else {
            self.err(req.tag, AUTH_E_NO_SESSION)
        }
    }

    fn err(&self, tag: u64, status: u64) -> Outcome {
        Outcome::Reply { reply: Reply::err(tag, status), minted: None, revocations: None }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;

    use super::*;
    use authabi::AUTH_E_BAD_CREDENTIAL;
    use crate::{FixedStore, LEDGER_MAX, SESSIONS_MAX};

    const BRAND: u64 = 0xAA;
    const FOREIGN: u64 = 0xBB;
    /// The fixture's single frozen source (a foreign grant — the own
    /// service decoy never reaches the core: the shell's boot walk
    /// filters it).
    const SOURCE: u64 = 0x10;

    fn auto_core() -> AuthCore<FixedStore> {
        AuthCore::new(
            FixedStore::single_admin(b"admin", 0, 0, authabi::AUTH_RIGHTS_ALL as u32, None).unwrap(),
            Mode::Auto,
            &[SOURCE],
        )
        .unwrap()
    }

    fn logon_core() -> AuthCore<FixedStore> {
        AuthCore::new(
            FixedStore::single_admin(b"admin", 0, 0, authabi::AUTH_RIGHTS_ALL as u32, None).unwrap(),
            Mode::Logon,
            &[SOURCE],
        )
        .unwrap()
    }

    fn req(opcode: u64, tag: u64, arg: u64, index: u64) -> Request {
        Request { opcode, tag, name: (0, 0), arg, index, brand: BRAND }
    }

    fn accept(core: &mut AuthCore<FixedStore>, req: Request) -> Outcome {
        core.accept(req, Env { credential: Credential::None, stamp: 1 })
    }

    fn reply_of(outcome: Outcome) -> Reply {
        match outcome {
            Outcome::Reply { reply, .. } => reply,
            Outcome::Mint { .. } => panic!("expected a reply"),
        }
    }

    #[test]
    fn session_live_distinguishes_two_logins_of_one_uid() {
        let mut core = logon_core();
        let login = req(AUTH_OP_LOGON, 1, VOID_CAP, 0);
        let first = reply_of(accept(&mut core, login));
        let second = reply_of(accept(&mut core, Request { brand: FOREIGN, ..login }));
        assert_eq!((first.status, second.status), (authabi::AUTH_OK, authabi::AUTH_OK));
        assert_ne!(first.word0, second.word0);
        assert!(core.retire_id(first.word0).is_some());
        for (id, expected) in [(first.word0, AUTH_E_NO_SESSION), (second.word0, authabi::AUTH_OK)] {
            assert_eq!(reply_of(accept(&mut core, req(AUTH_OP_SESSION_LIVE, 2, id, 0))).status, expected);
        }
    }

    #[test]
    fn user_rights_follow_the_open_sessions_of_the_uid() {
        let mut core = logon_core();
        let ask = |core: &mut AuthCore<FixedStore>| reply_of(accept(core, req(AUTH_OP_USER_RIGHTS, 3, 0, 0)));
        // A read: no session is bound for it.
        assert_eq!(ask(&mut core).status, AUTH_E_NO_SESSION);
        assert!(core.sessions().is_empty());
        assert_eq!(reply_of(accept(&mut core, req(AUTH_OP_LOGON, 1, VOID_CAP, 0))).status, authabi::AUTH_OK);
        let id = core.sessions().iter_live().next().unwrap().id;
        assert_eq!(ask(&mut core), Reply { word1: id, ..Reply::rights(3, authabi::AUTH_RIGHTS_ALL) });
        assert_eq!(reply_of(accept(&mut core, req(AUTH_OP_SESSION_LIVE, 5, id, 0))).status, authabi::AUTH_OK);
        assert_eq!(reply_of(accept(&mut core, req(AUTH_OP_SESSION_LIVE, 5, id + 1, 0))).status, AUTH_E_NO_SESSION);
        core.update_uid(0, 5, 9);
        assert_eq!(ask(&mut core), Reply { word1: id, ..Reply::rights(3, 9) });
        // Another uid has none; a word past 32 bits is no uid.
        assert_eq!(reply_of(accept(&mut core, req(AUTH_OP_USER_RIGHTS, 4, 1 << 32, 0))).status, AUTH_E_NO_SESSION);
        assert!(core.retire_uid(0).is_some());
        assert!(core.retire_uid(0).is_none());
        assert_eq!(ask(&mut core).status, AUTH_E_NO_SESSION);
    }

    #[test]
    fn auto_whoami_binds_the_default_principal() {
        let mut core = auto_core();
        let reply = reply_of(accept(&mut core, req(AUTH_OP_WHOAMI, 7, 0, 0)));
        assert_eq!(reply, Reply::identity(7, 0, 0));
        assert_eq!(core.sessions().len(), 1);
        // A second read from the same brand: no new session.
        let _ = accept(&mut core, req(AUTH_OP_WHOAMI, 8, 0, 0));
        assert_eq!(core.sessions().len(), 1);
    }

    #[test]
    fn rights_is_whoamis_exact_shape_with_the_mask_word() {
        // Auto mode: an unknown brand binds the default principal and
        // the mask answers ALL (the BETA owner's dictionary).
        let mut core = auto_core();
        let reply = reply_of(accept(&mut core, req(AUTH_OP_RIGHTS, 7, 0, 0)));
        assert_eq!(reply, Reply::rights(7, authabi::AUTH_RIGHTS_ALL));
        assert_eq!(core.sessions().len(), 1, "the read auto-binds, like WHOAMI");
        // A second read: no new session.
        let _ = accept(&mut core, req(AUTH_OP_RIGHTS, 8, 0, 0));
        assert_eq!(core.sessions().len(), 1);
        // Logon mode: the same refusal WHOAMI gives.
        let mut core = logon_core();
        assert_eq!(
            reply_of(accept(&mut core, req(AUTH_OP_RIGHTS, 1, 0, 0))),
            Reply::err(1, AUTH_E_NO_SESSION)
        );
        // A logon'd brand reads its own mask; a foreign brand with the
        // same session id cannot (the id is not authority — RIGHTS
        // never resolves by id, but the paired check holds anyway).
        let _ = accept(&mut core, req(AUTH_OP_LOGON, 2, VOID_CAP, 0));
        let reply = reply_of(accept(&mut core, req(AUTH_OP_RIGHTS, 3, 0, 0)));
        assert_eq!(reply, Reply::rights(3, authabi::AUTH_RIGHTS_ALL));
    }

    #[test]
    fn a_rights_word_snapshots_at_logon_not_at_read() {
        // The credentialed fixture's admin carries a zero rights word
        // (the shape's other spelling): the session is born with it,
        // and the read answers the snapshot — never a store re-read.
        let mut core = AuthCore::new(
            FixedStore::single_admin(b"admin", 0, 0, 0, Some(&[9, 9])).unwrap(),
            Mode::Logon,
            &[SOURCE],
        )
        .unwrap();
        let outcome = core.accept(
            req(AUTH_OP_LOGON, 1, 0x42, 0),
            Env { credential: Credential::Bytes(&[9, 9]), stamp: 1 },
        );
        assert_eq!(reply_of(outcome).status, authabi::AUTH_OK);
        let reply = reply_of(accept(&mut core, req(AUTH_OP_RIGHTS, 2, 0, 0)));
        assert_eq!(reply, Reply::rights(2, 0), "the logon's snapshot, not a re-read");
    }

    #[test]
    fn logon_mode_demands_a_verified_logon() {
        let mut core = logon_core();
        let reply = reply_of(accept(&mut core, req(AUTH_OP_WHOAMI, 1, 0, 0)));
        assert_eq!(reply, Reply::err(1, AUTH_E_NO_SESSION));
        // The store's admin is credential-less: a bare LOGON binds.
        let reply = reply_of(accept(&mut core, req(AUTH_OP_LOGON, 2, VOID_CAP, 0)));
        assert_eq!(reply.status, authabi::AUTH_OK);
        let reply = reply_of(accept(&mut core, req(AUTH_OP_WHOAMI, 3, 0, 0)));
        assert_eq!(reply, Reply::identity(3, 0, 0));
    }

    #[test]
    fn a_bad_credential_refuses_the_logon() {
        let mut core = AuthCore::new(
            FixedStore::single_admin(b"admin", 0, 0, 0, Some(&[9, 9])).unwrap(),
            Mode::Logon,
            &[SOURCE],
        )
        .unwrap();
        // No credential to a credentialed record: refused.
        let reply = reply_of(accept(&mut core, req(AUTH_OP_LOGON, 1, VOID_CAP, 0)));
        assert_eq!(reply, Reply::err(1, AUTH_E_BAD_CREDENTIAL));
        // The wrong secret: refused, no session.
        let outcome = core.accept(
            req(AUTH_OP_LOGON, 2, 0x42, 0),
            Env { credential: Credential::Bytes(b"wrong"), stamp: 1 },
        );
        assert_eq!(reply_of(outcome), Reply::err(2, AUTH_E_BAD_CREDENTIAL));
        assert!(core.sessions().is_empty());
        // The right secret: bound.
        let outcome = core.accept(
            req(AUTH_OP_LOGON, 3, 0x42, 0),
            Env { credential: Credential::Bytes(&[9, 9]), stamp: 1 },
        );
        assert_eq!(reply_of(outcome).status, authabi::AUTH_OK);
    }

    #[test]
    fn a_lying_credential_cap_refuses_the_shape() {
        let mut core = logon_core();
        let outcome = core.accept(
            req(AUTH_OP_LOGON, 1, 0xDEAD, 0),
            Env { credential: Credential::Unreadable, stamp: 1 },
        );
        assert_eq!(reply_of(outcome), Reply::err(1, AUTH_E_REFUSED));
        assert!(core.sessions().is_empty());
    }

    #[test]
    fn a_garbage_name_refuses_instead_of_degrading_to_the_default() {
        let mut core = logon_core();
        // A non-UTF8 byte pair in the name slots: a NoSuchPrincipal
        // refusal — never the default principal's session.
        let garbage = (0x0000_00FF_0000_00FEu64, 0u64); // b"\xfe\xff\0..."
        let mut req = req(AUTH_OP_LOGON, 1, VOID_CAP, 0);
        req.name = garbage;
        let reply = reply_of(accept(&mut core, req));
        assert_eq!(reply, Reply::err(1, AUTH_E_REFUSED));
        assert!(core.sessions().is_empty());
    }

    #[test]
    fn bundle_caps_mint_under_the_callers_brand_from_the_frozen_list() {
        let mut core = auto_core();
        let outcome = accept(&mut core, req(AUTH_OP_LOGON, 1, VOID_CAP, 0));
        // The bundle's length is the frozen list's — one fact.
        assert_eq!(reply_of(outcome), Reply::logged_in(1, 1, 1));
        let session = 1;
        // Index 0: the frozen source, minted under the caller's brand.
        let outcome = accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 2, session, 0));
        assert_eq!(outcome, Outcome::Mint { tag: 2, src_cap: SOURCE, brand: BRAND });
        let outcome = core.resume(Ok(0x100));
        assert_eq!(
            outcome,
            Outcome::Reply { reply: Reply::bundle_cap(2, 1), minted: Some(0x100), revocations: None }
        );
        // Index 1: past the frozen bundle — the stable bounds refusal.
        let reply = reply_of(accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 3, session, 1)));
        assert_eq!(reply, Reply::err(3, AUTH_E_BOUNDS));
        // Every mint is tracked (the LOGOFF ledger).
        assert_eq!(core.sessions().slot(0).unwrap().ledger.as_slice(), &[0x100]);
        assert!(core.sessions().check_invariants());
    }

    #[test]
    fn a_failed_mint_refuses_and_tracks_nothing() {
        let mut core = auto_core();
        let _ = accept(&mut core, req(AUTH_OP_LOGON, 1, VOID_CAP, 0));
        let outcome = accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 2, 1, 0));
        assert!(matches!(outcome, Outcome::Mint { .. }));
        let outcome = core.resume(Err(0x1FF));
        assert_eq!(reply_of(outcome), Reply::err(2, AUTH_E_REFUSED));
        assert_eq!(core.sessions().slot(0).unwrap().ledger.len(), 0);
    }

    #[test]
    fn a_foreign_brand_cannot_drive_another_session() {
        let mut core = auto_core();
        let reply = reply_of(accept(&mut core, req(AUTH_OP_LOGON, 1, VOID_CAP, 0)));
        let id = reply.word0;
        // The same id from another brand: refused as bad session —
        // knowledge of the id is not authority.
        let mut foreign = req(AUTH_OP_BUNDLE_CAP, 2, id, 0);
        foreign.brand = FOREIGN;
        let reply = reply_of(accept(&mut core, foreign));
        assert_eq!(reply, Reply::err(2, AUTH_E_BAD_SESSION));
        // And the foreign brand's WHOAMI binds its own session (auto).
        let mut foreign = req(AUTH_OP_WHOAMI, 3, 0, 0);
        foreign.brand = FOREIGN;
        let reply = reply_of(accept(&mut core, foreign));
        assert_eq!(reply, Reply::identity(3, 0, 0));
        assert_eq!(core.sessions().len(), 2);
    }

    #[test]
    fn logoff_hands_the_ledger_out_and_retires_the_session() {
        let mut core = auto_core();
        let reply = reply_of(accept(&mut core, req(AUTH_OP_LOGON, 1, VOID_CAP, 0)));
        let id = reply.word0;
        for tag in [2, 3] {
            let _ = accept(&mut core, req(AUTH_OP_BUNDLE_CAP, tag, id, 0));
            let outcome = core.resume(Ok(0x100 + tag));
            assert!(matches!(outcome, Outcome::Reply { minted: Some(_), .. }));
        }
        let outcome = accept(&mut core, req(AUTH_OP_LOGOFF, 4, id, 0));
        match outcome {
            Outcome::Reply { reply, minted, revocations } => {
                assert_eq!(reply, Reply::accepted(4));
                assert_eq!(minted, None);
                assert_eq!(
                    revocations.map(|l| l.as_slice().to_vec()),
                    Some(vec![0x102, 0x103]),
                    "the whole ledger went"
                );
            }
            _ => panic!("LOGOFF replies"),
        }
        assert!(core.sessions().is_empty());
        // The retired id never resolves again.
        let reply = reply_of(accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 5, id, 0)));
        assert_eq!(reply, Reply::err(5, AUTH_E_BAD_SESSION));
    }

    #[test]
    fn a_relogon_revokes_the_dropped_session() {
        let mut core = auto_core();
        let reply = reply_of(accept(&mut core, req(AUTH_OP_LOGON, 1, VOID_CAP, 0)));
        let id1 = reply.word0;
        let _ = accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 2, id1, 0));
        let _ = core.resume(Ok(0x100));
        // The re-logon: the new session's id, the old ledger revoked.
        let outcome = accept(&mut core, req(AUTH_OP_LOGON, 3, VOID_CAP, 0));
        let (reply, revocations) = match outcome {
            Outcome::Reply { reply, revocations, .. } => (reply, revocations),
            _ => panic!("LOGON replies"),
        };
        let id2 = reply.word0;
        assert_ne!(id1, id2, "ids never reuse");
        assert_eq!(revocations.map(|l| l.as_slice().to_vec()), Some(vec![0x100]));
        assert_eq!(core.sessions().len(), 1);
        // The old id is dead; the new one works.
        let reply = reply_of(accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 4, id1, 0)));
        assert_eq!(reply, Reply::err(4, AUTH_E_BAD_SESSION));
        let outcome = accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 5, id2, 0));
        assert!(matches!(outcome, Outcome::Mint { .. }));
        let reply = reply_of(core.resume(Ok(0x101)));
        assert_eq!(reply.status, authabi::AUTH_OK);
    }

    #[test]
    fn the_unknown_opcode_refuses() {
        let mut core = auto_core();
        let reply = reply_of(accept(&mut core, req(9, 1, 0, 0)));
        assert_eq!(reply, Reply::err(1, AUTH_E_BAD_OPCODE));
    }

    #[test]
    fn the_ledger_budget_refuses_before_the_mint() {
        let mut core = auto_core();
        let reply = reply_of(accept(&mut core, req(AUTH_OP_LOGON, 1, VOID_CAP, 0)));
        let id = reply.word0;
        let mut cap = 0x100;
        for tag in 0..LEDGER_MAX {
            let outcome = accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 100 + tag as u64, id, 0));
            assert!(matches!(outcome, Outcome::Mint { .. }));
            let outcome = core.resume(Ok(cap));
            assert!(matches!(outcome, Outcome::Reply { minted: Some(_), .. }));
            cap += 1;
        }
        // The budget's word: refused before the kernel sees anything.
        let reply = reply_of(accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 200, id, 0)));
        assert_eq!(reply, Reply::err(200, AUTH_E_NO_MEMORY));
    }

    #[test]
    fn a_stray_resume_refuses_and_never_panics() {
        let mut core = auto_core();
        let outcome = core.resume(Ok(0x100));
        assert_eq!(reply_of(outcome), Reply::err(0, AUTH_E_REFUSED));
    }

    #[test]
    fn an_accept_over_a_pending_mint_fails_closed() {
        let mut core = auto_core();
        let _ = accept(&mut core, req(AUTH_OP_LOGON, 1, VOID_CAP, 0));
        let _ = accept(&mut core, req(AUTH_OP_BUNDLE_CAP, 2, 1, 0));
        // The shell's contract: resume before the next accept. A
        // stray accept drops the stale pending mint (it was never
        // performed) — the new request proceeds, nothing is tracked.
        let reply = reply_of(accept(&mut core, req(AUTH_OP_WHOAMI, 3, 0, 0)));
        assert_eq!(reply, Reply::identity(3, 0, 0));
        assert_eq!(core.sessions().slot(0).unwrap().ledger.len(), 0);
    }

    #[test]
    fn capacity_evicts_the_stalest_auto_session_in_auto_mode() {
        let mut core = auto_core();
        let mut stamp: u64 = 0;
        for brand in 1..=SESSIONS_MAX as u64 {
            stamp += 1;
            let mut req = req(AUTH_OP_WHOAMI, brand, 0, 0);
            req.brand = brand;
            let outcome = core.accept(req, Env { credential: Credential::None, stamp });
            assert!(matches!(outcome, Outcome::Reply { revocations: None, .. }));
        }
        assert_eq!(core.sessions().len(), SESSIONS_MAX);
        // Brand 1 is the stalest (never re-read): the fresh auto bind
        // evicts it, its (empty) ledger rides the identity reply.
        stamp += 1;
        let mut req = req(AUTH_OP_WHOAMI, 999, 0, 0);
        req.brand = 0xF00D;
        let outcome = core.accept(req, Env { credential: Credential::None, stamp });
        match outcome {
            Outcome::Reply { reply, revocations, .. } => {
                assert_eq!(reply, Reply::identity(999, 0, 0));
                assert!(revocations.is_some(), "the evicted session's ledger rode out");
            }
            _ => panic!("WHOAMI replies"),
        }
        assert_eq!(core.sessions().len(), SESSIONS_MAX);
        assert!(core.sessions().of_brand(1).is_none(), "the stalest went");
        assert!(core.sessions().check_invariants());
    }
}
