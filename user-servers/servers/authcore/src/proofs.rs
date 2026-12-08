//! The Kani harnesses: symbolic-input proofs over the real (bounded)
//! tables — no panics (arithmetic overflow, out-of-bounds indexing,
//! division, divergence) after any single request and any
//! request+completion pair, the table's invariants holding throughout,
//! and the never-reuses property (two binds from distinct brands mint
//! distinct ids).
//!
//! The symbolic domains are bounded to the **platform's real
//! domains**, not to convenience: a brand word is a u32 on this
//! platform (`AUTH_SERVICE_BRAND` = `u32::from_le_bytes`), the name
//! slots ride two data words whose decision content (empty vs a
//! stored name vs garbage) is exhausted by the differential model
//! checker — the harnesses only need the byte-compares to be total.
//! Run: `cargo kani --package authcore` (the Kani bundle pins its own
//! nightly — the workspace's is irrelevant).

#![cfg(kani)]

use authabi::{
    Request, AUTH_OP_BUNDLE_CAP, AUTH_OP_LOGOFF, AUTH_OP_LOGON, AUTH_OP_RIGHTS, AUTH_OP_WHOAMI,
    AUTH_RIGHTS_ALL, VOID_CAP,
};

use crate::{AuthCore, Credential, Env, FixedStore, Mode, Outcome, SESSIONS_MAX};

/// The fixture the proofs run on: the BETA single-admin base, one
/// frozen source.
fn fixture() -> AuthCore<FixedStore> {
    AuthCore::new(
        FixedStore::single_admin(b"admin", 0, 0, AUTH_RIGHTS_ALL as u32, None).unwrap(),
        Mode::Auto,
        &[0x10],
    )
    .unwrap()
}

/// A symbolic request over the platform's real domains.
fn symbolic_request() -> Request {
    // The opcode: the four known words plus one unknown (every other
    // word shares the unknown-op path).
    let opcode: u32 = kani::any();
    kani::assume(opcode <= AUTH_OP_RIGHTS as u32);
    // The brand: a u32 word on this platform.
    let brand: u32 = kani::any();
    // The session-id word and the index: u32-range (an index past the
    // frozen list is the same stable branch, whatever the width).
    let arg: u32 = kani::any();
    let index: u32 = kani::any();
    let tag: u32 = kani::any();
    // The name's decision content (empty vs stored vs garbage) is the
    // model checker's exhaustive business; here the byte-compares
    // must merely be total.
    let name0: u16 = kani::any();
    let name = (name0 as u64, 0u64);
    Request {
        opcode: opcode as u64,
        tag: tag as u64,
        name,
        arg: arg as u64,
        index: index as u64,
        brand: brand as u64,
    }
}

/// The invariants the harnesses assert (the table's own check plus
/// the session-scoping property).
fn assert_invariants<G: crate::Gate>(core: &AuthCore<G>) {
    assert!(core.sessions().check_invariants());
    // Scoping: every live session's id resolves for *its* brand and
    // for no other (a two-brand sweep over the symbolic state).
    for at in 0..SESSIONS_MAX {
        if let Some(rec) = core.sessions().slot(at) {
            assert!(core.sessions().resolve(rec.brand, rec.id).is_ok());
            assert!(core.sessions().resolve(rec.brand.wrapping_add(1), rec.id).is_err());
        }
    }
}

#[kani::proof]
fn one_request_never_panics_and_holds_the_invariants() {
    let mut core = fixture();
    let req = symbolic_request();
    let stamp: u32 = kani::any();
    let outcome = core.accept(req, Env { credential: Credential::None, stamp: stamp as u64 });
    assert_invariants(&core);
    // A mint decision only rides BUNDLE_CAP.
    if let Outcome::Mint { .. } = outcome {
        assert_eq!(req.opcode, AUTH_OP_BUNDLE_CAP);
    }
}

#[kani::proof]
fn a_request_and_its_mint_completion_never_panic() {
    let mut core = fixture();
    let req = symbolic_request();
    let stamp: u32 = kani::any();
    let outcome = core.accept(req, Env { credential: Credential::None, stamp: stamp as u64 });
    // The mint's completion (the kernel's verdict is symbolic — both
    // the granted and the refused path must be total).
    let minted: Result<u32, u32> = if kani::any() { Ok(kani::any()) } else { Err(kani::any()) };
    let _ = core.resume(minted.map(|c| c as u64).map_err(|e| e as u64));
    assert_invariants(&core);
}

/// The never-reuses property, symbolically: two binds (from distinct
/// brands) never mint the same id.
#[kani::proof]
fn two_binds_never_share_an_id() {
    let mut core = fixture();
    let brand_a: u32 = kani::any();
    let brand_b: u32 = kani::any();
    kani::assume(brand_a != brand_b);
    let env = Env { credential: Credential::None, stamp: 1 };
    let req_a = Request {
        opcode: AUTH_OP_LOGON,
        tag: 1,
        name: (0, 0),
        arg: VOID_CAP,
        index: 0,
        brand: brand_a as u64,
    };
    let req_b = Request {
        opcode: AUTH_OP_LOGON,
        tag: 2,
        name: (0, 0),
        arg: VOID_CAP,
        index: 0,
        brand: brand_b as u64,
    };
    let out_a = core.accept(req_a, env);
    let out_b = core.accept(req_b, env);
    if let (Outcome::Reply { reply: ra, .. }, Outcome::Reply { reply: rb, .. }) = (&out_a, &out_b)
    {
        if ra.status == 0 && rb.status == 0 {
            assert_ne!(ra.word0, rb.word0, "two live sessions share an id");
        }
    }
    assert_invariants(&core);
}
