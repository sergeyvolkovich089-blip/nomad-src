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
use authcore::{AuthCore, Credential, Env, Gate, Outcome, CRED_MAX};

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
    doorbell: nomad::cap::CapHandle,
    as_cap: nomad::cap::CapHandle,
) -> u32 {
    let mut server = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(s) => s,
        Err(e) => return loop_exit(e),
    };
    let mut handler = AuthHandler { core, mint, frames, stamp: 0 };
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
    /// The delivery stamp (the loop's monotone counter — the eviction's
    /// ordering).
    stamp: u64,
}

impl<G: Gate, M: MintSeam, F: FrameReadSeam> nomad::server::Handler
    for AuthHandler<'_, G, M, F>
{
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        self.stamp = self.stamp.wrapping_add(1);
        let delivery = Delivery {
            data: &data,
            caps: &caps,
            brand: badge,
            marker: OPC_CALL,
            stamp: self.stamp,
        };
        match dispatch(self.core, self.mint, self.frames, delivery) {
            Verdict::Reply { data, caps } => nomad::server::Reply::Sync { r0: 0, data, caps },
            // Unreachable on the live path (the loop routes only
            // request-shaped frames here and the marker is always
            // `OPC_CALL`); the pure half's shape guard answers honestly
            // if it ever fires — no reply, never a fabricated one.
            Verdict::Park => nomad::server::Reply::None,
        }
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
            let mut handler =
                AuthHandler { core: &mut core, mint: &mut mint, frames: &mut frames, stamp: 0 };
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
