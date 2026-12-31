//! The run loop and the effect interpreter — the only kernel-touching
//! module besides the entry wiring. The port's loop is the shared
//! [`nomad::server::ServerLoop`] (one park point on the tranche's
//! `ROLE_DOORBELL`, the request frames riding the session rings, the
//! replies over the session's reply lane); this module contributes the
//! [`Handler`](nomad::server::Handler) adapter and the pure dispatch
//! half beneath it. A foreign delivery (a notification) routes to the
//! notify branch and parks again: SRV.Auth has no lines and no
//! watches, the doorbell is the whole world.

use authabi::{Request, AUTH_OP_LOGON, VOID_CAP};
use authcore::{AuthCore, Credential, Env, Gate, Outcome, SessionRec, CRED_MAX};

use crate::userdb::SessionChange;

/// The invocation marker of a CALL (the old kernel's `SYS_CALL`
/// opcode — the dispatch contract's word, kept as the pure half's
/// shape guard; the ServerLoop routes only request-shaped frames to
/// [`AuthHandler`], so the marker a `Delivery` carries is always this
/// word on the live path).
const OPC_CALL: u64 = 1;

/// The mint/revocation seam (the shell's kernel vocabulary): a mint
/// is a `CAP_MINT` of one of the frozen bundle sources under the
/// caller's brand (the port's spelling of the old
/// `SYS_ENDPOINT_GRANT` into the server's own space — the reply's cap
/// train moves the handle to the caller), a revocation `CAP_REVOKE`
/// (the derivation walks everywhere — the LOGOFF hygiene).
pub trait MintSeam {
    fn mint(&mut self, src_cap: u64, brand: u64) -> Result<u64, u64>;
    fn revoke(&mut self, cap: u64) -> Result<(), u64>;
}

/// The credential-frame seam: the bytes of the `LOGON` request's cap
/// (the real spelling: a one-page scratch window — `MEM_MAP` of the
/// conveyed frame read-only into the server's own space, copy,
/// `MEM_UNMAP`; the one-page budget is the shell's shape check — a
/// lying cap reads `None`).
pub trait FrameReadSeam {
    /// The credential's NUL-trimmed head into `out` (≤ `CRED_MAX`+1
    /// bytes, the returned length); `None` — the cap is void of a
    /// readable frame (the shape refusal).
    fn read(&mut self, cap: u64, out: &mut [u8; CRED_MAX + 1]) -> Option<usize>;
    /// Drops a conveyed reference cap once the server is done with it.
    fn drop_cap(&mut self, cap: u64) {
        let _ = cap;
    }
}

/// One delivery's verdict — the loop's routing word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Answer through the invocation's one-shot resume (the words;
    /// `BUNDLE_CAP`'s mint rides cap slot 0).
    Reply { data: [u64; 4], caps: [u64; 4] },
    /// Not ours — park again.
    Park,
}

/// One delivered invocation's face — the dispatch's whole input: the
/// delivered register file (`r1` = the marker, `r2..r5` = the data
/// slots, `r6..r9` = the caps), the delivery's brand word (the wait's
/// return) and the delivery stamp (the loop's monotone counter — the
/// eviction's ordering).
pub struct Delivery<'a> {
    pub data: &'a [u64; 4],
    pub caps: &'a [u64; 4],
    pub brand: u64,
    pub marker: u64,
    pub stamp: u64,
}

/// Serves one delivered invocation: the marker check, the decode, the
/// credential prefetch (the only outside fact a `LOGON` decision
/// needs), the core's first phase and — for a requested mint — the
/// mint itself and the core's completion.
pub fn dispatch<G: Gate, M: MintSeam, F: FrameReadSeam>(
    core: &mut AuthCore<G>,
    mint: &mut M,
    frames: &mut F,
    d: Delivery,
) -> Verdict {
    if d.marker != OPC_CALL {
        return Verdict::Park;
    }
    let req = Request::decode(d.data, d.caps, d.brand);
    let mut cred_buf = [0u8; CRED_MAX + 1];
    let credential = if req.opcode == AUTH_OP_LOGON && req.arg != VOID_CAP {
        match frames.read(req.arg, &mut cred_buf) {
            Some(len) => Credential::Bytes(&cred_buf[..len]),
            None => Credential::Unreadable,
        }
    } else {
        Credential::None
    };
    let outcome = core.accept(req, Env { credential, stamp: d.stamp });
    interpret(core, mint, outcome)
}

/// The effect interpreter: performs the mint the core requested,
/// feeds the kernel's verdict back, walks the revocation ledgers,
/// encodes the reply. (`resume` never answers with a mint — the
/// interpreter completes the phase.)
fn interpret<G: Gate, M: MintSeam>(
    core: &mut AuthCore<G>,
    mint: &mut M,
    outcome: Outcome,
) -> Verdict {
    let outcome = match outcome {
        Outcome::Mint { src_cap, brand, .. } => core.resume(mint.mint(src_cap, brand)),
        done => done,
    };
    match outcome {
        Outcome::Mint { .. } => Verdict::Park,
        Outcome::Reply { reply, minted, revocations } => {
            if let Some(ledger) = revocations {
                for cap in ledger.as_slice() {
                    // Best-effort (§13): the session dies either way —
                    // a failed revoke's derivation dies with the
                    // server's own cap.
                    let _ = mint.revoke(*cap);
                }
            }
            let mut data = [0u64; 4];
            let mut caps = [VOID_CAP; 4];
            reply.encode(&mut data, &mut caps);
            if let Some(cap) = minted {
                caps[0] = cap;
            }
            Verdict::Reply { data, caps }
        }
    }
}

/// The first opcode of the user plane (include/proto/users.nidl).
pub const USERS_OP_FIRST: u64 = authabi::users::USERS_OP_USER_LIST;

/// The user plane behind the same door: one request's words in, the
/// reply's words out (frames, watchers and the store are its own).
pub trait UserPlaneSeam {
    fn serve(&mut self, badge: u64, data: &[u64; 4], caps: &[u64; 4]) -> ([u64; 4], [u64; 4]);
    /// Who the next proof comes from (a `LOGON` as well).
    fn caller(&mut self, badge: u64) {
        let _ = badge;
    }
    /// What the served request means for open sessions, one at a time.
    fn next_session_change(&mut self) -> Option<SessionChange> {
        None
    }
    /// LOGON opened a session.
    fn session_opened(&mut self, id: u64, uid: u32, name: &str, badge: u64) {
        let _ = (id, uid, name, badge);
    }
    /// After every request: forgets the sessions that ended and tells
    /// the watchers what changed.
    fn settle(&mut self, is_live: &dyn Fn(u64) -> bool) {
        let _ = is_live;
    }
    /// The client is gone.
    fn disconnected(&mut self, badge: u64) {
        let _ = badge;
    }
}

/// The per-user FS session seam: creates/labels `/home/<name>` with
/// `u<uid>` and opens a user-scoped `srv-fs` session on `LOGON`, and
/// closes it (`FS_OP_END_SESSION`) on `LOGOFF` / re-logon / eviction.
pub trait FsSessionSeam {
    fn on_logon(&mut self, session_id: u64, uid: u32, name: &str) -> Option<u64> {
        let _ = (session_id, uid, name);
        None
    }
    fn retain_sessions(&mut self, is_live: &dyn Fn(u64) -> bool) {
        let _ = is_live;
    }
}

/// No-op FS session seam for tests / environments without an FS road.
pub struct NoFsSessions;
impl FsSessionSeam for NoFsSessions {}

/// Background PBKDF2-SHA384 offload seam so password hashing never stalls
/// `srv-auth`'s main IPC loop.
pub trait HashOffloadSeam {
    /// Returns `(salt, iterations)` if `name` uses PBKDF2-SHA384 in the
    /// opened store.
    fn logon_params(&mut self, name: Option<&[u8]>) -> Option<([u8; 16], u32)> {
        let _ = name;
        None
    }
    /// Submits a password-hashing job to the worker thread. Returns `true`
    /// when accepted (reply will be deferred until `take()` returns it).
    fn submit(&mut self, id: u64, password: &[u8], salt: [u8; 16], iterations: u32) -> bool {
        let _ = (id, password, salt, iterations);
        false
    }
    /// Polls one completed job: `(id, salt, iterations, hash)`.
    fn take(&mut self) -> Option<(u64, [u8; 16], u32, [u8; 48])> {
        None
    }
    /// Feeds a precomputed hash into the store for the immediately
    /// following `dispatch`.
    fn set_precomputed(&mut self, salt: [u8; 16], iterations: u32, hash: [u8; 48]) {
        let _ = (salt, iterations, hash);
    }
}

/// No-op offload seam (synchronous fallback / tests).
pub struct NoHashOffload;
impl HashOffloadSeam for NoHashOffload {}

/// One deferred `LOGON` waiting for the background hashing worker.
struct PendingLogon {
    id: u64,
    token: nomad::server::ReplyToken,
    badge: u64,
    data: [u64; 4],
    cred: [u8; CRED_MAX + 1],
    cred_len: usize,
}

const PENDING_LOGONS_MAX: usize = 8;

/// Decodes the packed 16-byte login name from `LOGON`'s `data[2..4]`.
fn decode_login_name(w0: u64, w1: u64, out: &mut [u8; 16]) -> &str {
    out[..8].copy_from_slice(&w0.to_le_bytes());
    out[8..].copy_from_slice(&w1.to_le_bytes());
    let len = out.iter().position(|&b| b == 0).unwrap_or(16);
    match core::str::from_utf8(&out[..len]) {
        Ok(s) if !s.is_empty() => s,
        _ => authabi::DEFAULT_USER_NAME,
    }
}

/// The run loop over the shared transport: park on the service
/// doorbell (the tranche's `ROLE_DOORBELL`, a conveyed reference),
/// dispatch every request frame, reply through the session's reply
/// lane. Returns the loop's error word when the doorbell dies — the
/// composition root turns that into the task exit (the supervisor's
/// cue). **Runs only on the nomad target** (the libnomad syscall
/// stubs); the host tests drive `dispatch` and the handler adapter
/// directly.
///
/// The port's one honest difference from the old loop, stated: the
/// shared [`nomad::server::ServerLoop`] treats a refused reply send
/// (a dead client's reply lane) as a transport error and exits — the
/// old loop dropped the reply and re-parked (the 2026-11-14 audit's
/// dead-client discipline). The loop is every ported server's shared
/// transport; its reply lane is the session's own conveyance, and a
/// dead lane mid-flight is protocol damage there. The composition
/// root's exit code (4+) carries the word.
pub fn run<G: Gate, M: MintSeam, F: FrameReadSeam>(
    core: &mut AuthCore<G>,
    mint: &mut M,
    frames: &mut F,
    users: &mut dyn UserPlaneSeam,
    fs_sessions: &mut dyn FsSessionSeam,
    hash_offload: &mut dyn HashOffloadSeam,
    doorbell: nomad::cap::CapHandle,
    as_cap: nomad::cap::CapHandle,
) -> u32 {
    let mut server = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(s) => s,
        Err(e) => return loop_exit(e),
    };
    let mut handler = AuthHandler {
        core,
        mint,
        frames,
        users,
        fs_sessions,
        hash_offload,
        pending: [const { None }; PENDING_LOGONS_MAX],
        next_job_id: 1,
        stamp: 0,
    };
    // The supervisor's cue: the doorbell died or the kernel refused.
    loop_exit(server.run(&mut handler))
}

/// The loop's error word as the process exit code (the disk shim's
/// vocabulary — the module docs' exit table's 4+ row).
fn loop_exit(e: nomad::server::LoopError) -> u32 {
    match e {
        nomad::server::LoopError::Kernel(c) => 0x100 + c,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    }
}

/// The auth server's [`nomad::server::Handler`]: one request frame in,
/// one reply out — the pure dispatch (`dispatch` + `interpret`)
/// unchanged under the adapter.
struct AuthHandler<'a, G: Gate, M: MintSeam, F: FrameReadSeam> {
    core: &'a mut AuthCore<G>,
    mint: &'a mut M,
    frames: &'a mut F,
    /// The user plane (include/proto/users.nidl, opcodes 32 and up).
    users: &'a mut dyn UserPlaneSeam,
    /// Per-user FS sessions (`FS_OP_USER_SESSION` / `FS_OP_END_SESSION`).
    fs_sessions: &'a mut dyn FsSessionSeam,
    /// Background password-hashing worker seam.
    hash_offload: &'a mut dyn HashOffloadSeam,
    /// Deferred `LOGON` requests awaiting worker completion.
    pending: [Option<PendingLogon>; PENDING_LOGONS_MAX],
    next_job_id: u64,
    /// The delivery stamp (the loop's monotone counter — the eviction's
    /// ordering).
    stamp: u64,
}

impl<G: Gate, M: MintSeam, F: FrameReadSeam> AuthHandler<'_, G, M, F> {
    /// A retired session's bundle goes back.
    fn revoke(&mut self, rec: SessionRec) {
        for cap in rec.ledger.as_slice() {
            let _ = self.mint.revoke(*cap);
        }
    }

    /// Closes the user FS sessions whose auth session ended.
    fn close_fs_sessions(&mut self) {
        let sessions = self.core.sessions();
        self.fs_sessions.retain_sessions(&|sid| sessions.iter_live().any(|s| s.id == sid));
    }

    fn settle(&mut self) {
        let sessions = self.core.sessions();
        self.users.settle(&|sid| sessions.iter_live().any(|s| s.id == sid));
    }

    /// AUTH_E_REFUSED, and the request's capabilities are gone.
    fn refused(&mut self, data: &[u64; 4], caps: &[u64; 4]) -> nomad::server::Reply {
        for &c in caps.iter().filter(|&&c| c != VOID_CAP) {
            self.frames.drop_cap(c);
        }
        let mut out = [0u64; 4];
        let mut out_caps = [VOID_CAP; 4];
        authabi::Reply::err(data[1], authabi::AUTH_E_REFUSED).encode(&mut out, &mut out_caps);
        nomad::server::Reply::Sync { r0: 0, data: out, caps: out_caps }
    }

    /// Carries account changes over to the open sessions.
    fn apply_session_changes(&mut self) {
        let mut ended = false;
        while let Some(change) = self.users.next_session_change() {
            match change {
                SessionChange::End { uid } => {
                    while let Some(rec) = self.core.retire_uid(uid) {
                        self.revoke(rec);
                        ended = true;
                    }
                }
                SessionChange::EndOne { id } => {
                    if let Some(rec) = self.core.retire_id(id) {
                        self.revoke(rec);
                        ended = true;
                    }
                }
                SessionChange::Update { uid, gid, rights } => self.core.update_uid(uid, gid, rights),
            }
        }
        if ended {
            self.close_fs_sessions();
        }
        self.settle();
    }

    fn finish_verdict(&mut self, req_op: u64, req_name: (u64, u64), verdict: Verdict) -> nomad::server::Reply {
        match verdict {
            Verdict::Reply { data, mut caps } => {
                // Close any user FS sessions whose auth session ended (LOGOFF,
                // re-logon, or eviction).
                self.close_fs_sessions();
                // On successful LOGON: create/label /home/<name> and open the
                // user's FS session, returning its cap in caps[0].
                if req_op == AUTH_OP_LOGON && data[1] == authabi::AUTH_OK {
                    let sid = data[2];
                    if let Some(rec) = self.core.sessions().iter_live().find(|s| s.id == sid) {
                        let mut name_buf = [0u8; 16];
                        let name = decode_login_name(req_name.0, req_name.1, &mut name_buf);
                        self.users.session_opened(sid, rec.uid, name, rec.brand);
                        if let Some(fs_cap) = self.fs_sessions.on_logon(sid, rec.uid, name) {
                            caps[0] = fs_cap;
                        }
                    }
                }
                self.settle();
                nomad::server::Reply::Sync { r0: 0, data, caps }
            }
            Verdict::Park => nomad::server::Reply::None,
        }
    }
}

impl<G: Gate, M: MintSeam, F: FrameReadSeam> nomad::server::Handler
    for AuthHandler<'_, G, M, F>
{
    fn disconnected(&mut self, badge: u64) {
        self.users.disconnected(badge);
        // A program's badge is never used again: the session it opened
        // would hold its slot for good. A login screen may come back.
        if permabi::is_auth_app_brand(badge)
            && let Some(rec) = self.core.retire_brand(badge)
        {
            self.revoke(rec);
            self.close_fs_sessions();
        }
        self.settle();
    }

    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        self.stamp = self.stamp.wrapping_add(1);
        if data[0] >= USERS_OP_FIRST {
            let (data, caps) = self.users.serve(badge, &data, &caps);
            self.apply_session_changes();
            return nomad::server::Reply::Sync { r0: 0, data, caps };
        }
        if permabi::is_accounts_app_brand(badge) {
            return self.refused(&data, &caps);
        }
        self.users.caller(badge);
        let req_op = data[0];
        let req_name = (data[2], data[3]);
        let delivery = Delivery {
            data: &data,
            caps: &caps,
            brand: badge,
            marker: OPC_CALL,
            stamp: self.stamp,
        };
        let verdict = dispatch(self.core, self.mint, self.frames, delivery);
        for &c in &caps {
            if c != VOID_CAP {
                self.frames.drop_cap(c);
            }
        }
        self.finish_verdict(req_op, req_name, verdict)
    }

    fn request_token(
        &mut self,
        token: nomad::server::ReplyToken,
        badge: u64,
        data: [u64; 4],
        caps: [u64; 4],
    ) -> nomad::server::Reply {
        // Per-brand serialization: reject overlapping auth requests from a
        // brand while its deferred LOGON is still hashing in the background.
        if data[0] < USERS_OP_FIRST
            && (permabi::is_accounts_app_brand(badge) || self.pending.iter().flatten().any(|p| p.badge == badge))
        {
            return self.refused(&data, &caps);
        }
        // Offload PBKDF2-SHA384 password hashing for LOGON to the background
        // worker so the main IPC loop never stalls.
        if data[0] == AUTH_OP_LOGON && caps[0] != VOID_CAP {
            if let Some(slot) = self.pending.iter().position(|p| p.is_none()) {
                let mut name_buf = [0u8; 16];
                name_buf[..8].copy_from_slice(&data[2].to_le_bytes());
                name_buf[8..].copy_from_slice(&data[3].to_le_bytes());
                let nlen = name_buf.iter().position(|&b| b == 0).unwrap_or(16);
                let name_opt = if nlen > 0 { Some(&name_buf[..nlen]) } else { None };
                if let Some((salt, iterations)) = self.hash_offload.logon_params(name_opt) {
                    let mut cred = [0u8; CRED_MAX + 1];
                    if let Some(cred_len) = self.frames.read(caps[0], &mut cred) {
                        let id = self.next_job_id;
                        self.next_job_id = self.next_job_id.wrapping_add(1).max(1);
                        if self.hash_offload.submit(id, &cred[..cred_len], salt, iterations) {
                            for &c in &caps {
                                if c != VOID_CAP {
                                    self.frames.drop_cap(c);
                                }
                            }
                            self.pending[slot] = Some(PendingLogon {
                                id,
                                token,
                                badge,
                                data,
                                cred,
                                cred_len,
                            });
                            return nomad::server::Reply::Deferred;
                        }
                    }
                }
            }
        }
        self.request(badge, data, caps)
    }

    fn take_completed(&mut self) -> Option<(nomad::server::ReplyToken, nomad::server::Reply)> {
        let (id, salt, iterations, hash) = self.hash_offload.take()?;
        let pos = self.pending.iter().position(|p| p.as_ref().is_some_and(|j| j.id == id))?;
        let job = self.pending[pos].take()?;
        self.stamp = self.stamp.wrapping_add(1);
        self.users.caller(job.badge);
        self.hash_offload.set_precomputed(salt, iterations, hash);
        let req = Request::decode(&job.data, &[VOID_CAP; 4], job.badge);
        let outcome = self.core.accept(
            req,
            Env { credential: Credential::Bytes(&job.cred[..job.cred_len]), stamp: self.stamp },
        );
        let verdict = interpret(self.core, self.mint, outcome);
        let reply = self.finish_verdict(job.data[0], (job.data[2], job.data[3]), verdict);
        Some((job.token, reply))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use super::*;
    use authabi::{Reply, AUTH_OK, AUTH_OP_BUNDLE_CAP, AUTH_OP_LOGOFF};
    use authcore::{FixedStore, Mode};
    use nomad::server::Handler as _;

    struct NoUsers;
    impl UserPlaneSeam for NoUsers {
        fn serve(&mut self, _badge: u64, data: &[u64; 4], _caps: &[u64; 4]) -> ([u64; 4], [u64; 4]) {
            ([data[1], authabi::users::USERS_E_NO_STORE, 0, 0], [VOID_CAP; 4])
        }
    }

    /// The scripted mint: every mint/revoke recorded.
    struct FakeMint {
        minted: Vec<(u64, u64)>, // (src, brand)
        next_cap: u64,
        mint_fails: bool,
        revoked: Vec<u64>,
    }

    impl FakeMint {
        fn new() -> Self {
            Self { minted: Vec::new(), next_cap: 0x100, mint_fails: false, revoked: Vec::new() }
        }
    }

    impl MintSeam for FakeMint {
        fn mint(&mut self, src_cap: u64, brand: u64) -> Result<u64, u64> {
            if self.mint_fails {
                return Err(0x1FF);
            }
            self.minted.push((src_cap, brand));
            let cap = self.next_cap;
            self.next_cap += 1;
            Ok(cap)
        }

        fn revoke(&mut self, cap: u64) -> Result<(), u64> {
            self.revoked.push(cap);
            Ok(())
        }
    }

    /// The scripted credential frames: keyed by cap id.
    struct FakeFrames {
        frames: Vec<(u64, Vec<u8>)>,
    }

    impl FakeFrames {
        fn with(cap: u64, bytes: &[u8]) -> Self {
            Self { frames: vec![(cap, bytes.to_vec())] }
        }
    }

    impl FrameReadSeam for FakeFrames {
        fn read(&mut self, cap: u64, out: &mut [u8; CRED_MAX + 1]) -> Option<usize> {
            let (_, bytes) = self.frames.iter().find(|(c, _)| *c == cap)?;
            let len = bytes.len().min(out.len());
            out[..len].copy_from_slice(&bytes[..len]);
            Some(len)
        }
    }

    fn core() -> AuthCore<FixedStore> {
        AuthCore::new(
            FixedStore::single_admin(b"admin", 0, 0, authabi::AUTH_RIGHTS_ALL as u32, None).unwrap(),
            Mode::Auto,
            // One frozen source (a foreign grant) — the boot walk's
            // filter already ran; the own service decoy never
            // reaches the core.
            &[0x10],
        )
        .unwrap()
    }

    /// A CALL's delivery (the marker is the CALL opcode — the old
    /// kernel's word, kept by the dispatch contract).
    fn call<F: FrameReadSeam>(
        core: &mut AuthCore<FixedStore>,
        mint: &mut FakeMint,
        frames: &mut F,
        brand: u64,
        data: &[u64; 4],
        caps: &[u64; 4],
        stamp: u64,
    ) -> Verdict {
        dispatch(
            core,
            mint,
            frames,
            Delivery { data, caps, brand, marker: OPC_CALL, stamp },
        )
    }

    fn logon(core: &mut AuthCore<FixedStore>, mint: &mut FakeMint, brand: u64, tag: u64) -> u64 {
        let data = [AUTH_OP_LOGON, tag, 0, 0];
        let caps = [VOID_CAP, 0, 0, 0];
        match call(core, mint, &mut FakeFrames { frames: Vec::new() }, brand, &data, &caps, 1) {
            Verdict::Reply { data, caps } => {
                assert_eq!(Reply::decode(&data).status, AUTH_OK);
                assert_eq!(caps, [VOID_CAP; 4]);
                Reply::decode(&data).word0
            }
            Verdict::Park => panic!("a CALL must answer"),
        }
    }

    /// Every user-plane word reports the same change.
    struct OneChange(Option<SessionChange>);
    impl UserPlaneSeam for OneChange {
        fn serve(&mut self, _badge: u64, data: &[u64; 4], _caps: &[u64; 4]) -> ([u64; 4], [u64; 4]) {
            self.0 = Some(SessionChange::End { uid: data[2] as u32 });
            ([data[1], 0, 0, 0], [VOID_CAP; 4])
        }
        fn next_session_change(&mut self) -> Option<SessionChange> {
            self.0.take()
        }
    }

    struct OpenFs(Vec<u64>);
    impl FsSessionSeam for OpenFs {
        fn on_logon(&mut self, session_id: u64, _uid: u32, _name: &str) -> Option<u64> {
            self.0.push(session_id);
            Some(0x500 + session_id)
        }
        fn retain_sessions(&mut self, is_live: &dyn Fn(u64) -> bool) {
            self.0.retain(|id| is_live(*id));
        }
    }

    #[test]
    fn an_ended_account_loses_its_sessions_and_a_dead_program_its_own() {
        use nomad::server::Handler;
        let (mut core, mut mint) = (core(), FakeMint::new());
        let (mut frames, mut users) = (FakeFrames { frames: Vec::new() }, OneChange(None));
        let (mut fs, mut hash) = (OpenFs(Vec::new()), NoHashOffload);
        let mut handler = AuthHandler {
            core: &mut core,
            mint: &mut mint,
            frames: &mut frames,
            users: &mut users,
            fs_sessions: &mut fs,
            hash_offload: &mut hash,
            pending: [const { None }; PENDING_LOGONS_MAX],
            next_job_id: 1,
            stamp: 0,
        };
        let void = [VOID_CAP, 0, 0, 0];
        let app = permabi::auth_app_brand(7);
        handler.request(0xAA, [AUTH_OP_LOGON, 1, 0, 0], void);
        handler.request(app, [AUTH_OP_LOGON, 1, 0, 0], void);
        assert_eq!(handler.core.sessions().len(), 2);
        // A login screen may reconnect, a program's badge never returns.
        handler.disconnected(0xAA);
        assert_eq!(handler.core.sessions().len(), 2);
        handler.disconnected(app);
        assert_eq!(handler.core.sessions().len(), 1);
        // Another account's change leaves the session alone.
        handler.request(0xBB, [USERS_OP_FIRST + 2, 1, 999, 0], void);
        assert_eq!(handler.core.sessions().len(), 1);
        let uid = handler.core.sessions().iter_live().next().unwrap().uid;
        handler.request(0xBB, [USERS_OP_FIRST + 2, 1, uid as u64, 0], void);
        assert!(handler.core.sessions().is_empty());
        assert!(fs.0.is_empty(), "the file sessions close with them");
    }

    #[test]
    fn a_foreign_delivery_parks_and_a_call_answers() {
        let mut core = core();
        let mut mint = FakeMint::new();
        let mut frames = FakeFrames { frames: Vec::new() };
        // A notification's shape (marker != CALL): parks, no reply.
        let verdict = dispatch(
            &mut core,
            &mut mint,
            &mut frames,
            Delivery { data: &[6u64, 0, 0, 0], caps: &[VOID_CAP; 4], brand: 0xAA, marker: 6, stamp: 1 },
        );
        assert_eq!(verdict, Verdict::Park);
        // The CALL answers with the session id and the bundle's length.
        let data = [AUTH_OP_LOGON, 9, 0, 0];
        let caps = [VOID_CAP, 0, 0, 0];
        let verdict = call(&mut core, &mut mint, &mut frames, 0xAA, &data, &caps, 2);
        let Verdict::Reply { data, caps } = verdict else {
            panic!("a CALL must answer")
        };
        let reply = Reply::decode(&data);
        assert_eq!(reply.tag, 9);
        assert_eq!(reply.status, AUTH_OK);
        assert_eq!(reply.word1, 1, "the bundle's length rides the reply");
        assert_eq!(caps, [VOID_CAP; 4]);
    }

    #[test]
    fn the_mint_rides_the_replys_cap_slot_under_the_callers_brand() {
        let mut core = core();
        let mut mint = FakeMint::new();
        let mut frames = FakeFrames { frames: Vec::new() };
        let id = logon(&mut core, &mut mint, 0xAA, 1);
        let data = [AUTH_OP_BUNDLE_CAP, 2, id, 0];
        let caps = [VOID_CAP, 0, 0, 0];
        let verdict = call(&mut core, &mut mint, &mut frames, 0xAA, &data, &caps, 2);
        let Verdict::Reply { data, caps } = verdict else {
            panic!("a CALL must answer")
        };
        let reply = Reply::decode(&data);
        assert_eq!(reply.status, AUTH_OK);
        assert_eq!(reply.word0, 1, "the bundle's length");
        assert_eq!(caps[0], 0x100, "the mint rides cap slot 0");
        assert_eq!(mint.minted, vec![(0x10, 0xAA)], "the brand is the caller's");
    }

    #[test]
    fn logoff_revokes_through_the_seam() {
        let mut core = core();
        let mut mint = FakeMint::new();
        let mut frames = FakeFrames { frames: Vec::new() };
        let id = logon(&mut core, &mut mint, 0xAA, 1);
        let data = [AUTH_OP_BUNDLE_CAP, 2, id, 0];
        let caps = [VOID_CAP, 0, 0, 0];
        let _ = call(&mut core, &mut mint, &mut frames, 0xAA, &data, &caps, 2);
        let data = [AUTH_OP_LOGOFF, 3, id, 0];
        let verdict = call(&mut core, &mut mint, &mut frames, 0xAA, &data, &caps, 3);
        let Verdict::Reply { data, .. } = verdict else {
            panic!("a CALL must answer")
        };
        assert_eq!(Reply::decode(&data).status, AUTH_OK);
        assert_eq!(mint.revoked, vec![0x100], "the ledger went through the seam");
    }

    #[test]
    fn a_lying_credential_cap_refuses_through_the_seam() {
        let mut core = core();
        let mut mint = FakeMint::new();
        // The cap names no frame the seam can read: the shape refusal.
        let data = [AUTH_OP_LOGON, 1, 0, 0];
        let caps = [0xDEAD, 0, 0, 0];
        let verdict = call(&mut core, &mut mint, &mut FakeFrames { frames: Vec::new() }, 0xAA, &data, &caps, 1);
        let Verdict::Reply { data, .. } = verdict else {
            panic!("a CALL must answer")
        };
        assert_eq!(Reply::decode(&data).status, authabi::AUTH_E_REFUSED);
        assert!(core.sessions().is_empty());
        // A readable frame verifies (the credential-less admin: any
        // presented credential to a credential-less record refuses —
        // the shape lies; a void cap binds).
        let mut frames = FakeFrames::with(0x42, b"whatever");
        let readable = [0x42, 0, 0, 0];
        let verdict = call(&mut core, &mut mint, &mut frames, 0xBB, &data, &readable, 2);
        let Verdict::Reply { data, .. } = verdict else {
            panic!("a CALL must answer")
        };
        assert_eq!(Reply::decode(&data).status, authabi::AUTH_E_BAD_CREDENTIAL);
    }

    /// The port's Handler adapter: a request frame in, a `Reply::Sync`
    /// out — the mint riding the reply's cap train, the stamp advancing
    /// per delivery (the eviction's ordering survives the adapter).
    #[test]
    fn the_handler_adapter_maps_frames_to_sync_replies() {
        let mut core = core();
        let mut mint = FakeMint::new();
        let mut frames = FakeFrames { frames: Vec::new() };
        let stamp;
        {
            let mut handler = AuthHandler {
                core: &mut core,
                mint: &mut mint,
                frames: &mut frames,
                users: &mut NoUsers,
                fs_sessions: &mut NoFsSessions,
                hash_offload: &mut NoHashOffload,
                pending: [const { None }; PENDING_LOGONS_MAX],
                next_job_id: 1,
                stamp: 0,
            };
            // A LOGON: the reply's data mirrors the pure dispatch's
            // words.
            let reply = handler.request(0xAA, [AUTH_OP_LOGON, 9, 0, 0], [VOID_CAP, 0, 0, 0]);
            let nomad::server::Reply::Sync { r0, data, caps } = reply else {
                panic!("a CALL must answer through the session's reply lane")
            };
            assert_eq!(r0, 0);
            assert_eq!(Reply::decode(&data).status, AUTH_OK);
            assert_eq!(caps, [nomad::wire::VOID_CAP; 4]);
            // A BUNDLE_CAP: the minted cap rides the reply's cap slot 0.
            let id = Reply::decode(&data).word0;
            let reply = handler.request(0xAA, [AUTH_OP_BUNDLE_CAP, 2, id, 0], [VOID_CAP, 0, 0, 0]);
            let nomad::server::Reply::Sync { caps, .. } = reply else {
                panic!("a CALL must answer")
            };
            assert_eq!(caps[0], 0x100, "the mint rides the reply's cap train");
            stamp = handler.stamp;
        }
        assert_eq!(mint.minted, vec![(0x10, 0xAA)]);
        // The stamp advanced twice (the adapter's monotone counter).
        assert_eq!(stamp, 2);
    }
}
