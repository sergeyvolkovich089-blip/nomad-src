extern crate std;

use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;
use std::vec::Vec;

use ed25519_compact::{KeyPair, Seed};
use keysabi::*;
use libtrust::{purpose, Anchor, Cert, DevModeStatement, KeyId, ALG_ED25519};

use crate::core::*;

const SEC: u64 = 1_000_000_000;
const NOW: u64 = 1_000_000 * SEC;

fn kp(n: u8) -> KeyPair {
    KeyPair::from_seed(Seed::new([n; 32]))
}
fn id(k: &KeyPair) -> KeyId {
    KeyId::of(ALG_ED25519, &k.pk)
}

#[derive(Default)]
struct FrameWorld {
    frames: HashMap<u64, Vec<u8>>,
    written: HashMap<u64, Vec<u8>>,
    dropped: Vec<u64>,
    next: u64,
    sent: Vec<(u64, u64)>,
    /// Channels that answer Dead / Full.
    dead: Vec<u64>,
    full: Vec<u64>,
}

#[derive(Clone, Default)]
struct Frames_(Rc<std::cell::RefCell<FrameWorld>>);

impl Frames_ {
    fn put(&self, bytes: &[u8]) -> u64 {
        let mut w = self.0.borrow_mut();
        w.next += 1;
        let cap = 100 + w.next;
        let mut page = std::vec![0u8; 4096];
        page[..bytes.len()].copy_from_slice(bytes);
        w.frames.insert(cap, page);
        cap
    }
    fn blank(&self) -> u64 {
        self.put(&[])
    }
}

impl Frames for Frames_ {
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<(), ()> {
        let w = self.0.borrow();
        let f = w.frames.get(&cap).ok_or(())?;
        if f.len() < out.len() {
            return Err(());
        }
        out.copy_from_slice(&f[..out.len()]);
        Ok(())
    }
    fn write_frame(&mut self, cap: u64, data: &[u8]) -> Result<(), ()> {
        let mut w = self.0.borrow_mut();
        let f = w.frames.get_mut(&cap).ok_or(())?;
        if f.len() < data.len() {
            return Err(());
        }
        f[..data.len()].copy_from_slice(data);
        w.written.insert(cap, data.to_vec());
        Ok(())
    }
    fn drop_cap(&mut self, cap: u64) {
        self.0.borrow_mut().dropped.push(cap);
    }
    fn send_word(&mut self, cap: u64, word: u64) -> Sent {
        let mut w = self.0.borrow_mut();
        if w.dead.contains(&cap) {
            return Sent::Dead;
        }
        if w.full.contains(&cap) {
            return Sent::Full;
        }
        w.sent.push((cap, word));
        Sent::Yes
    }
}

#[derive(Clone)]
struct Clock_(Rc<Cell<Option<u64>>>);
impl Clock for Clock_ {
    fn now(&self) -> Option<u64> {
        self.0.get()
    }
}

#[allow(dead_code)]
struct World {
    keys: Keys<Frames_, Clock_>,
    frames: Frames_,
    clock: Rc<Cell<Option<u64>>>,
    root: KeyPair,
    app: KeyPair,
    dev: KeyPair,
    device: KeyPair,
}

const ADMIN: u64 = KEYS_BADGE_ADMIN | 1;
const USER: u64 = 1;

/// root: CA|KEY_ROTATE|APP_SIGN|TOKEN_ISSUE; app: APP_SIGN|CA (the
/// build's key); dev: APP_SIGN|CA|DEV.
fn world() -> World {
    let (root, app, dev, device) = (kp(1), kp(2), kp(3), kp(9));
    let anchors = std::vec![
        Anchor::ed25519(*root.pk, purpose::CA | purpose::KEY_ROTATE | purpose::APP_SIGN | purpose::TOKEN_ISSUE, 0, 255),
        Anchor::ed25519(*app.pk, purpose::APP_SIGN | purpose::CA, 0, 255),
        Anchor::ed25519(*dev.pk, purpose::APP_SIGN | purpose::CA | purpose::DEV, 0, 255),
    ];
    let frames = Frames_::default();
    let clock = Rc::new(Cell::new(Some(NOW)));
    let snap = Snapshot::new(anchors, id(&device));
    let keys = Keys::new(frames.clone(), Clock_(clock.clone()), snap);
    World { keys, frames, clock, root, app, dev, device }
}

fn call(w: &mut World, badge: u64, op: u64, a: u64, b: u64, cap: u64) -> [u64; 4] {
    w.keys.serve(badge, [op, 77, a, b], [cap, VOID_CAP, VOID_CAP, VOID_CAP]).data
}

fn status(r: [u64; 4]) -> u64 {
    assert_eq!(r[0], 77, "the tag is echoed");
    r[1]
}

fn msg(n: u8) -> [u8; 64] {
    [n; 64]
}

fn verify_frame(msg: &[u8; 64], signer: &KeyPair, signer_id: &[u8; 32], certs: &[Cert]) -> Vec<u8> {
    let mut f = VerifyFrame::ZERO;
    f.msg = *msg;
    f.sig = *signer.sk.sign(msg, None);
    f.signer = *signer_id;
    for (i, c) in certs.iter().enumerate() {
        f.certs[i * 512..(i + 1) * 512].copy_from_slice(&c.to_bytes());
    }
    let mut out = std::vec![0u8; 4096];
    f.encode_into(&mut out).unwrap();
    out
}

fn cert(issuer: &KeyPair, subject: &KeyPair, purposes: u32, path_len: u8) -> Cert {
    let mut c = Cert::unsigned(id(issuer), *subject.pk, purposes, NOW - 100 * SEC, NOW + 100 * SEC, path_len);
    c.sign(&issuer.sk);
    c
}

fn verify_direct(w: &mut World, signer: &KeyPair, m: u8) -> [u64; 4] {
    let f = verify_frame(&msg(m), signer, &id(signer).0, &[]);
    let cap = w.frames.put(&f);
    call(w, USER, KEYS_OP_VERIFY, KEYS_PURPOSE_APP_SIGN, 0, cap)
}

fn verify_chain_call(w: &mut World, leaf_key: &KeyPair, m: u8, certs: &[Cert]) -> [u64; 4] {
    let f = verify_frame(&msg(m), leaf_key, &[0; 32], certs);
    let cap = w.frames.put(&f);
    call(w, USER, KEYS_OP_VERIFY, KEYS_PURPOSE_APP_SIGN, certs.len() as u64, cap)
}

fn statement(w: &World, signer: &KeyPair, on: bool, nonce: u64) -> Vec<u8> {
    let s = DevModeStatement::sign(&signer.sk, id(signer), id(&w.device), on, NOW + 600 * SEC, nonce);
    let mut proof = std::vec![0u8; 4096];
    proof[..160].copy_from_slice(&s.to_bytes());
    proof
}

// ---------------------------------------------------------------------

#[test]
fn the_abi_and_libtrust_agree_on_purposes() {
    assert_eq!(KEYS_PURPOSE_APP_SIGN, purpose::APP_SIGN as u64);
    assert_eq!(KEYS_PURPOSE_TOKEN_ISSUE, purpose::TOKEN_ISSUE as u64);
    assert_eq!(KEYS_PURPOSE_FS_WRAP, purpose::FS_WRAP as u64);
    assert_eq!(KEYS_PURPOSE_CA, purpose::CA as u64);
    assert_eq!(KEYS_PURPOSE_DEV, purpose::DEV as u64);
    assert_eq!(KEYS_PURPOSE_KEY_ROTATE, purpose::KEY_ROTATE as u64);
    assert_eq!(KEYS_PURPOSE_LICENSE_ISSUE, purpose::LICENSE_ISSUE as u64);
    assert_eq!(KEYS_ALG_ED25519, ALG_ED25519 as u64);
    assert_eq!(libtrust::CERT_LEN, 512);
}

#[test]
fn legacy_anchor_direct_signature_launches() {
    let mut w = world();
    let app = kp(2);
    let r = verify_direct(&mut w, &app, 1);
    assert_eq!(status(r), KEYS_OK);
    assert_eq!(r[2], 1, "the epoch");
    assert_eq!(r[3] & 0xFFFF_FFFF, (purpose::APP_SIGN | purpose::CA) as u64);
    assert_eq!(r[3] >> 32, 0, "not via DEV");
}

#[test]
fn a_bad_signature_a_stranger_and_a_wrong_purpose_are_refused() {
    let mut w = world();
    // A signature over another message.
    let mut f = VerifyFrame::ZERO;
    f.msg = msg(1);
    f.sig = *kp(2).sk.sign(&msg(2), None);
    f.signer = id(&kp(2)).0;
    let mut bytes = std::vec![0u8; 4096];
    f.encode_into(&mut bytes).unwrap();
    let cap = w.frames.put(&bytes);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, 1, 0, cap)), KEYS_E_BAD_SIG);
    // A key nobody trusts.
    let r = verify_direct(&mut w, &kp(55), 1);
    assert_eq!(status(r), KEYS_E_NO_KEY);
    // The anchor does not hold the asked purpose.
    let f = verify_frame(&msg(1), &kp(2), &id(&kp(2)).0, &[]);
    let cap = w.frames.put(&f);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, KEYS_PURPOSE_TOKEN_ISSUE, 0, cap)), KEYS_E_DENIED);
}

#[test]
fn the_dev_key_launches_only_in_developer_mode() {
    let mut w = world();
    let dev = kp(3);
    assert_eq!(status(verify_direct(&mut w, &dev, 1)), KEYS_E_NO_KEY);
    // The root says: on.
    let root = kp(1);
    let proof = statement(&w, &root, true, 1);
    let cap = w.frames.put(&proof);
    let r = call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, cap);
    assert_eq!(status(r), KEYS_OK);
    assert_eq!(r[2], 2, "the epoch moved");
    let r = verify_direct(&mut w, &dev, 1);
    assert_eq!(status(r), KEYS_OK);
    assert_eq!(r[3] >> 32, 1, "the verdict says it ends at a DEV anchor");
    // The administrator's door switches it off without a proof.
    let r = call(&mut w, ADMIN, KEYS_OP_DEVMODE_SET, 0, 0, VOID_CAP);
    assert_eq!(status(r), KEYS_OK);
    assert_eq!(status(verify_direct(&mut w, &dev, 1)), KEYS_E_NO_KEY);
    // The build's own key was never affected.
    assert_eq!(status(verify_direct(&mut w, &kp(2), 1)), KEYS_OK);
}

#[test]
fn the_developer_mode_switch_is_guarded() {
    let mut w = world();
    let root = kp(1);
    // No proof, no admin: denied. No proof, admin, but "on": denied.
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 0, 0, VOID_CAP)), KEYS_E_DENIED);
    assert_eq!(status(call(&mut w, ADMIN, KEYS_OP_DEVMODE_SET, 1, 0, VOID_CAP)), KEYS_E_DENIED);
    // A statement signed by a key that is not the root.
    let cap = w.frames.put(&statement(&w, &kp(66), true, 1));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, cap)), KEYS_E_NO_KEY);
    // A key that holds no KEY_ROTATE (the app key).
    let cap = w.frames.put(&statement(&w, &kp(2), true, 1));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, cap)), KEYS_E_DENIED);
    // The dev anchor cannot turn itself on.
    let cap = w.frames.put(&statement(&w, &kp(3), true, 1));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, cap)), KEYS_E_NO_KEY);
    // A statement for another device.
    let other = DevModeStatement::sign(&root.sk, id(&root), id(&kp(10)), true, NOW + 600 * SEC, 1);
    let mut proof = std::vec![0u8; 4096];
    proof[..160].copy_from_slice(&other.to_bytes());
    let cap = w.frames.put(&proof);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, cap)), KEYS_E_WRONG_DEVICE);
    // The statement says "off" but the call asks for "on".
    let cap = w.frames.put(&statement(&w, &root, false, 1));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, cap)), KEYS_E_BAD_FRAME);
    assert!(w.keys.snapshot().epoch == 1 && !w.keys.snapshot().devmode, "nothing changed");
}

#[test]
fn a_statement_cannot_be_replayed() {
    let mut w = world();
    let root = kp(1);
    let on = w.frames.put(&statement(&w, &root, true, 5));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, on)), KEYS_OK);
    // Off by an administrator, then the old "on" again.
    assert_eq!(status(call(&mut w, ADMIN, KEYS_OP_DEVMODE_SET, 0, 0, VOID_CAP)), KEYS_OK);
    let again = w.frames.put(&statement(&w, &root, true, 5));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, again)), KEYS_E_REPLAY);
    let older = w.frames.put(&statement(&w, &root, true, 3));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, older)), KEYS_E_REPLAY);
    let newer = w.frames.put(&statement(&w, &root, true, 6));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, newer)), KEYS_OK);
}

#[test]
fn an_expired_statement_and_no_clock() {
    let mut w = world();
    let root = kp(1);
    w.clock.set(Some(NOW + 3600 * SEC));
    let cap = w.frames.put(&statement(&w, &root, true, 1));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, cap)), KEYS_E_EXPIRED);
    w.clock.set(None);
    let cap = w.frames.put(&statement(&w, &root, true, 2));
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, cap)), KEYS_E_NO_CLOCK);
}

#[test]
fn a_ca_with_key_rotate_may_sign_the_statement() {
    let mut w = world();
    let (root, ca) = (kp(1), kp(20));
    let c = cert(&root, &ca, purpose::CA | purpose::KEY_ROTATE, 0);
    let s = DevModeStatement::sign(&ca.sk, id(&ca), id(&w.device), true, NOW + 600 * SEC, 1);
    let mut proof = std::vec![0u8; 4096];
    proof[..160].copy_from_slice(&s.to_bytes());
    proof[160..160 + 512].copy_from_slice(&c.to_bytes());
    let cap = w.frames.put(&proof);
    // cert_count 0 would mean "the signer is an anchor"; here one cert.
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 0, cap)), KEYS_E_NO_KEY);
    let cap = w.frames.put(&proof);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_DEVMODE_SET, 1, 1, cap)), KEYS_OK);
}

#[test]
fn a_certificate_chain_verifies_and_the_verdict_is_cached() {
    let mut w = world();
    let (root, ca, leaf) = (kp(1), kp(20), kp(21));
    let mid = cert(&root, &ca, purpose::CA | purpose::APP_SIGN, 1);
    let lc = cert(&ca, &leaf, purpose::APP_SIGN, 0);
    let r = verify_chain_call(&mut w, &leaf, 1, &[lc, mid]);
    assert_eq!(status(r), KEYS_OK);
    assert_eq!(r[3] & 0xFFFF_FFFF, purpose::APP_SIGN as u64);
    assert_eq!(w.keys.cache_hits(), 0);
    // The same chain, a different message: a hit, and the message is
    // still verified.
    let r = verify_chain_call(&mut w, &leaf, 2, &[lc, mid]);
    assert_eq!(status(r), KEYS_OK);
    assert_eq!(w.keys.cache_hits(), 1);
    // A forged message signature on a cached chain still fails.
    let mut f = VerifyFrame::ZERO;
    f.msg = msg(3);
    f.sig = *kp(99).sk.sign(&msg(3), None);
    f.certs[..512].copy_from_slice(&lc.to_bytes());
    f.certs[512..1024].copy_from_slice(&mid.to_bytes());
    let mut bytes = std::vec![0u8; 4096];
    f.encode_into(&mut bytes).unwrap();
    let cap = w.frames.put(&bytes);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, 1, 2, cap)), KEYS_E_BAD_SIG);
    assert_eq!(w.keys.cache_hits(), 2, "the chain came from the cache, the data did not pass");
}

#[test]
fn an_epoch_bump_retires_the_cache_and_a_revoked_root_stops_the_chain() {
    let mut w = world();
    let (root, leaf) = (kp(1), kp(21));
    let lc = cert(&root, &leaf, purpose::APP_SIGN, 0);
    assert_eq!(status(verify_chain_call(&mut w, &leaf, 1, &[lc])), KEYS_OK);
    // Revoke the root by short id, as an administrator.
    let short = id(&root).short();
    let r = call(&mut w, ADMIN, KEYS_OP_ANCHOR_REVOKE, short, 0, VOID_CAP);
    assert_eq!(status(r), KEYS_OK);
    assert_eq!(r[2], 2);
    assert_eq!(status(verify_chain_call(&mut w, &leaf, 2, &[lc])), KEYS_E_REVOKED);
    // Revoking is idempotent, needs the admin badge and a known anchor.
    assert_eq!(status(call(&mut w, ADMIN, KEYS_OP_ANCHOR_REVOKE, short, 0, VOID_CAP)), KEYS_OK);
    assert_eq!(w.keys.snapshot().epoch, 2);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_ANCHOR_REVOKE, id(&kp(2)).short(), 0, VOID_CAP)), KEYS_E_DENIED);
    assert_eq!(status(call(&mut w, ADMIN, KEYS_OP_ANCHOR_REVOKE, 12345, 0, VOID_CAP)), KEYS_E_NO_KEY);
    // The revoked root's direct signatures stop too.
    let f = verify_frame(&msg(1), &root, &id(&root).0, &[]);
    let cap = w.frames.put(&f);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, 1, 0, cap)), KEYS_E_REVOKED);
}

#[test]
fn a_cached_verdict_does_not_outlive_the_certificate() {
    let mut w = world();
    let (root, leaf) = (kp(1), kp(21));
    let lc = cert(&root, &leaf, purpose::APP_SIGN, 0); // valid until NOW+100s
    assert_eq!(status(verify_chain_call(&mut w, &leaf, 1, &[lc])), KEYS_OK);
    w.clock.set(Some(NOW + 200 * SEC));
    assert_eq!(status(verify_chain_call(&mut w, &leaf, 2, &[lc])), KEYS_E_EXPIRED);
}

#[test]
fn without_a_clock_certificates_fail_closed_but_anchors_still_sign() {
    let mut w = world();
    w.clock.set(None);
    let (root, leaf) = (kp(1), kp(21));
    let lc = cert(&root, &leaf, purpose::APP_SIGN, 0);
    assert_eq!(status(verify_chain_call(&mut w, &leaf, 1, &[lc])), KEYS_E_NO_CLOCK);
    assert_eq!(status(verify_direct(&mut w, &kp(2), 1)), KEYS_OK);
}

#[test]
fn a_frame_that_cannot_be_read_is_a_refusal_not_a_pass() {
    let mut w = world();
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, 1, 0, VOID_CAP)), KEYS_E_BAD_FRAME);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, 1, 0, 9999)), KEYS_E_BAD_FRAME);
    // An empty frame names no signer: whichever anchor it is, none verifies.
    let cap = w.frames.blank();
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, 1, 0, cap)), KEYS_E_BAD_SIG);
    // Out-of-range words.
    let cap = w.frames.blank();
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, 0, 0, cap)), KEYS_E_BAD_FRAME);
    let cap = w.frames.blank();
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, 1, 8, cap)), KEYS_E_BAD_FRAME);
    let cap = w.frames.blank();
    assert_eq!(status(call(&mut w, USER, KEYS_OP_VERIFY, 0x1000, 0, cap)), KEYS_E_BAD_FRAME);
}

#[test]
fn every_cap_a_request_carries_is_dropped() {
    let mut w = world();
    let cap = w.frames.put(&verify_frame(&msg(1), &kp(2), &id(&kp(2)).0, &[]));
    let stray = w.frames.blank();
    let r = w.keys.serve(USER, [KEYS_OP_EPOCH, 5, 0, 0], [stray, cap, VOID_CAP, VOID_CAP]).data;
    assert_eq!(r[1], KEYS_OK);
    let dropped = w.frames.0.borrow().dropped.clone();
    assert!(dropped.contains(&stray) && dropped.contains(&cap));
}

#[test]
fn anchors_are_added_by_a_rotating_issuer_and_narrowed() {
    let mut w = world();
    let (root, new) = (kp(1), kp(30));
    // The root also holds DEV? It does not: the new anchor cannot get it,
    // whatever the certificate claims.
    let c = cert(&root, &new, purpose::CA | purpose::APP_SIGN | purpose::DEV | purpose::KEY_ROTATE, 2);
    let cap = w.frames.put(&c.to_bytes());
    let r = call(&mut w, USER, KEYS_OP_ANCHOR_ADD, 0, 0, cap);
    assert_eq!(status(r), KEYS_OK);
    assert_eq!(r[3], (purpose::CA | purpose::APP_SIGN | purpose::KEY_ROTATE) as u64, "DEV was not inherited");
    assert_eq!(w.keys.snapshot().anchors.len(), 4);
    assert_eq!(w.keys.snapshot().epoch, 2);
    // The new anchor signs a launch directly.
    assert_eq!(status(verify_direct(&mut w, &new, 1)), KEYS_OK);
    // Again: it exists.
    let cap = w.frames.put(&c.to_bytes());
    assert_eq!(status(call(&mut w, USER, KEYS_OP_ANCHOR_ADD, 0, 0, cap)), KEYS_E_EXISTS);
    // An issuer without KEY_ROTATE (the app anchor) may not add.
    let other = cert(&kp(2), &kp(31), purpose::APP_SIGN, 0);
    let cap = w.frames.put(&other.to_bytes());
    assert_eq!(status(call(&mut w, USER, KEYS_OP_ANCHOR_ADD, 0, 0, cap)), KEYS_E_DENIED);
    // An unknown issuer.
    let stranger = cert(&kp(77), &kp(32), purpose::APP_SIGN, 0);
    let cap = w.frames.put(&stranger.to_bytes());
    assert_eq!(status(call(&mut w, USER, KEYS_OP_ANCHOR_ADD, 0, 0, cap)), KEYS_E_NO_KEY);
    // A certificate whose signature was broken after the fact.
    let mut bad = cert(&root, &kp(33), purpose::APP_SIGN, 0);
    bad.purpose |= purpose::TOKEN_ISSUE;
    let cap = w.frames.put(&bad.to_bytes());
    assert_eq!(status(call(&mut w, USER, KEYS_OP_ANCHOR_ADD, 0, 0, cap)), KEYS_E_BAD_SIG);
}

#[test]
fn anchors_added_below_a_bounded_issuer_get_a_bounded_path() {
    let mut w = world();
    let (root, a, b) = (kp(1), kp(30), kp(31));
    // The first added anchor: a CA with KEY_ROTATE, path_len 1.
    let ca = cert(&root, &a, purpose::CA | purpose::KEY_ROTATE | purpose::APP_SIGN, 1);
    let cap = w.frames.put(&ca.to_bytes());
    assert_eq!(status(call(&mut w, USER, KEYS_OP_ANCHOR_ADD, 0, 0, cap)), KEYS_OK);
    // It adds a CA below itself: allowed once (path_len 1 → 0).
    let below = cert(&a, &b, purpose::CA | purpose::APP_SIGN, 5);
    let cap = w.frames.put(&below.to_bytes());
    assert_eq!(status(call(&mut w, USER, KEYS_OP_ANCHOR_ADD, 0, 0, cap)), KEYS_OK);
    let snap = w.keys.snapshot();
    let added = snap.anchors.iter().find(|x| x.id == id(&b)).unwrap();
    assert_eq!(added.path_len, 0);
}

#[test]
fn trust_query_epoch_and_the_anchor_list() {
    let mut w = world();
    let root = kp(1);
    let short = id(&root).short();
    let r = call(&mut w, USER, KEYS_OP_TRUST_QUERY, short, 0, VOID_CAP);
    assert_eq!(status(r), KEYS_OK);
    assert_eq!(r[3], (purpose::CA | purpose::KEY_ROTATE | purpose::APP_SIGN | purpose::TOKEN_ISSUE) as u64);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_TRUST_QUERY, short, KEYS_PURPOSE_FS_WRAP, VOID_CAP)), KEYS_E_DENIED);
    assert_eq!(status(call(&mut w, USER, KEYS_OP_TRUST_QUERY, 4242, 0, VOID_CAP)), KEYS_E_NO_KEY);
    // The dev anchor is invisible to TRUST_QUERY while the mode is off.
    assert_eq!(status(call(&mut w, USER, KEYS_OP_TRUST_QUERY, id(&kp(3)).short(), 0, VOID_CAP)), KEYS_E_NO_KEY);

    let r = call(&mut w, USER, KEYS_OP_EPOCH, 0, 0, VOID_CAP);
    assert_eq!((r[1], r[2], r[3]), (KEYS_OK, 1, 0));

    // The list, with the dev anchor marked dormant.
    let out = w.frames.blank();
    let r = call(&mut w, USER, KEYS_OP_ANCHORS_GET, 0, 0, out);
    assert_eq!((r[1], r[2], r[3]), (KEYS_OK, 3, 1));
    let bytes = w.frames.0.borrow().written[&out].clone();
    let rows: Vec<keysabi::Anchor> = (0..3).map(|i| keysabi::Anchor::decode(&bytes[i * 128..]).unwrap()).collect();
    assert_eq!(rows[0].key_id, id(&root).0);
    assert_eq!(rows[2].flags as u64 & KEYS_ANCHOR_DORMANT, KEYS_ANCHOR_DORMANT);
    assert_eq!(rows[1].flags, 0);
    // Past the end: nothing.
    let out = w.frames.blank();
    assert_eq!(call(&mut w, USER, KEYS_OP_ANCHORS_GET, 3, 0, out)[2], 0);
}

#[test]
fn events_are_queued_for_the_watchers() {
    let mut w = world();
    let short = id(&kp(1)).short();
    // `prepare` leaves the queue for the watchers' flush (`serve` flushes).
    w.keys.prepare(ADMIN, [KEYS_OP_ANCHOR_REVOKE, 77, short, 0], [VOID_CAP; 4]);
    let proof = w.frames.put(&statement(&w, &kp(1), true, 1));
    // The root is revoked now: the statement is refused, no event for it.
    match w.keys.prepare(USER, [KEYS_OP_DEVMODE_SET, 78, 1, 0], [proof, VOID_CAP, VOID_CAP, VOID_CAP]) {
        crate::core::Prepared::Done(a) => assert_ne!(a.data[1], KEYS_OK),
        _ => panic!("a quick word"),
    }
    let ev = w.keys.take_events();
    assert_eq!(ev, std::vec![KEYS_EVENT_REVOKED << 32 | short & 0xFFFF_FFFF]);
    assert!(w.keys.take_events().is_empty());
}

#[test]
fn later_stage_words_answer_unsupported_and_unknown_ones_bad_opcode() {
    let mut w = world();
    for op in [KEYS_OP_KEY_OPEN, KEYS_OP_SIGN, KEYS_OP_UNWRAP, KEYS_OP_SYNC, KEYS_OP_LICENSE_OPEN] {
        assert_eq!(status(call(&mut w, ADMIN, op, 0, 0, VOID_CAP)), KEYS_E_UNSUPPORTED, "op {op}");
    }
    assert_eq!(status(call(&mut w, ADMIN, 9999, 0, 0, VOID_CAP)), KEYS_E_BAD_OPCODE);
}

#[test]
fn the_cache_is_a_ring() {
    let mut w = world();
    let root = kp(1);
    // CACHE_SIZE + 5 different leaves; all verify, none leaks past the cap.
    for n in 0..(CACHE_SIZE as u8 + 5) {
        let leaf = kp(100 + n);
        let lc = cert(&root, &leaf, purpose::APP_SIGN, 0);
        assert_eq!(status(verify_chain_call(&mut w, &leaf, 1, &[lc])), KEYS_OK);
    }
    // The first leaf was pushed out: no hit, but still a pass.
    let leaf = kp(100);
    let lc = cert(&root, &leaf, purpose::APP_SIGN, 0);
    let before = w.keys.cache_hits();
    assert_eq!(status(verify_chain_call(&mut w, &leaf, 2, &[lc])), KEYS_OK);
    assert_eq!(w.keys.cache_hits(), before);
}

// -- the loader's gate dialect -------------------------------------------

const GATE: u64 = permabi::PM_GATE_BRAND;

fn gate_record(signer: &KeyPair, image: u8, manifest: u8) -> Vec<u8> {
    let mut rec = std::vec![0u8; 4096];
    rec[..32].copy_from_slice(&[image; 32]);
    rec[32..64].copy_from_slice(&[manifest; 32]);
    let sig = signer.sk.sign(&rec[..64], None);
    rec[64..128].copy_from_slice(&*sig);
    rec
}

fn authorize(w: &mut World, rec: &[u8]) -> [u64; 4] {
    let cap = w.frames.put(rec);
    w.keys.serve(GATE, [permabi::PM_OP_AUTHORIZE, 9, 0, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]).data
}

#[test]
fn the_gate_dialect_admits_what_an_anchor_signed() {
    let mut w = world();
    let r = authorize(&mut w, &gate_record(&kp(2), 1, 2));
    assert_eq!(r, [9, permabi::PM_OK, permabi::PM_AUTH_VERIFIED, 0]);
    // A stranger's signature, a tampered digest, the dormant dev key.
    let r = authorize(&mut w, &gate_record(&kp(55), 1, 2));
    assert_eq!(r[2], permabi::PM_AUTH_REFUSED);
    let mut rec = gate_record(&kp(2), 1, 2);
    rec[0] ^= 1;
    assert_eq!(authorize(&mut w, &rec)[2], permabi::PM_AUTH_REFUSED);
    assert_eq!(authorize(&mut w, &gate_record(&kp(3), 1, 2))[2], permabi::PM_AUTH_REFUSED);
    // A revoked anchor stops admitting.
    call(&mut w, ADMIN, KEYS_OP_ANCHOR_REVOKE, id(&kp(2)).short(), 0, VOID_CAP);
    assert_eq!(authorize(&mut w, &gate_record(&kp(2), 1, 2))[2], permabi::PM_AUTH_REFUSED);
}

#[test]
fn the_gate_dialect_is_unsigned_only_in_the_development_world() {
    let mut w = world();
    w.keys.signcheck = false;
    // Even a bad record: the documented "no check at all" mode.
    let r = authorize(&mut w, &gate_record(&kp(55), 1, 2));
    assert_eq!(r, [9, permabi::PM_OK, permabi::PM_AUTH_UNSIGNED, 0]);
    // VERIFY itself still checks.
    assert_eq!(status(verify_direct(&mut w, &kp(55), 1)), KEYS_E_NO_KEY);
}

#[test]
fn the_gate_door_speaks_nothing_but_authorize_and_keeps_keys_words_out() {
    let mut w = world();
    // A keys word on the loader's door is a bad opcode in the loader's tongue.
    let r = w.keys.serve(GATE, [KEYS_OP_ANCHOR_REVOKE, 4, id(&kp(1)).short(), 0], [VOID_CAP; 4]).data;
    assert_eq!(r, [4, permabi::PM_E_BAD_OPCODE, 0, 0]);
    assert_eq!(w.keys.snapshot().revoked.len(), 0, "and it changed nothing");
    // No frame, an unreadable frame.
    let r = w.keys.serve(GATE, [permabi::PM_OP_AUTHORIZE, 5, 0, 0], [VOID_CAP; 4]).data;
    assert_eq!(r[1], permabi::PM_E_BAD_FRAME);
    let r = w.keys.serve(GATE, [permabi::PM_OP_AUTHORIZE, 6, 0, 0], [9999, VOID_CAP, VOID_CAP, VOID_CAP]).data;
    assert_eq!(r[1], permabi::PM_E_BAD_HANDLE);
    // The conveyed frame is dropped, as every cap is.
    let cap = w.frames.put(&gate_record(&kp(2), 1, 2));
    w.keys.serve(GATE, [permabi::PM_OP_AUTHORIZE, 7, 0, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]);
    assert!(w.frames.0.borrow().dropped.contains(&cap));
}

#[test]
fn without_a_platform_key_no_statement_is_accepted() {
    let mut w = world();
    let root = kp(1);
    // The same statement, but the device fingerprint is unset.
    let snap = Snapshot::new(w.keys.snapshot().anchors.clone(), KeyId([0; 32]));
    let mut keys = Keys::new(w.frames.clone(), Clock_(w.clock.clone()), snap);
    let s = DevModeStatement::sign(&root.sk, id(&root), KeyId([0; 32]), true, NOW + 600 * SEC, 1);
    let mut proof = std::vec![0u8; 4096];
    proof[..160].copy_from_slice(&s.to_bytes());
    let cap = w.frames.put(&proof);
    let r = keys.serve(USER, [KEYS_OP_DEVMODE_SET, 3, 1, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]).data;
    assert_eq!(r[1], KEYS_E_DENIED);
}

// -- watchers ---------------------------------------------------------------

fn watch(w: &mut World, badge: u64, word: u64, cap: u64) -> u64 {
    status(call(w, badge, KEYS_OP_WATCH, word, 0, cap))
}

fn revoke_app(w: &mut World) {
    assert_eq!(status(call(w, ADMIN, KEYS_OP_ANCHOR_REVOKE, id(&kp(2)).short(), 0, VOID_CAP)), KEYS_OK);
}

#[test]
fn a_watcher_hears_the_events_and_keeps_its_channel() {
    let mut w = world();
    let ch = w.frames.blank();
    assert_eq!(watch(&mut w, USER, 0, ch), KEYS_OK);
    assert_eq!(w.keys.watcher_count(), 1);
    assert!(!w.frames.0.borrow().dropped.contains(&ch), "the table keeps the channel");
    revoke_app(&mut w);
    let ev = KEYS_EVENT_REVOKED << 32 | id(&kp(2)).short() & 0xFFFF_FFFF;
    assert_eq!(w.frames.0.borrow().sent, std::vec![(ch, ev)]);
    // The queue is drained: another request sends nothing more.
    call(&mut w, USER, KEYS_OP_EPOCH, 0, 0, VOID_CAP);
    assert_eq!(w.frames.0.borrow().sent.len(), 1);
}

#[test]
fn a_watcher_may_ask_for_a_word_of_its_own() {
    let mut w = world();
    let ch = w.frames.blank();
    assert_eq!(watch(&mut w, USER, 0xAB, ch), KEYS_OK);
    revoke_app(&mut w);
    assert_eq!(w.frames.0.borrow().sent, std::vec![(ch, 0xAB)]);
}

#[test]
fn a_second_subscription_of_a_client_replaces_the_first() {
    let mut w = world();
    let (a, b) = (w.frames.blank(), w.frames.blank());
    assert_eq!(watch(&mut w, USER, 0, a), KEYS_OK);
    assert_eq!(watch(&mut w, USER, 0, b), KEYS_OK);
    assert_eq!(w.keys.watcher_count(), 1);
    assert!(w.frames.0.borrow().dropped.contains(&a), "the old channel is closed");
    revoke_app(&mut w);
    let sent = w.frames.0.borrow().sent.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, b);
    // Another client has its own.
    let c = w.frames.blank();
    assert_eq!(watch(&mut w, USER + 1, 0, c), KEYS_OK);
    assert_eq!(w.keys.watcher_count(), 2);
}

#[test]
fn a_dead_channel_ends_the_subscription_a_full_one_loses_the_event() {
    let mut w = world();
    let (dead, full, ok) = (w.frames.blank(), w.frames.blank(), w.frames.blank());
    {
        let mut f = w.frames.0.borrow_mut();
        f.dead.push(dead);
        f.full.push(full);
    }
    assert_eq!(watch(&mut w, 11, 0, dead), KEYS_OK);
    assert_eq!(watch(&mut w, 12, 0, full), KEYS_OK);
    assert_eq!(watch(&mut w, 13, 0, ok), KEYS_OK);
    revoke_app(&mut w);
    assert_eq!(w.keys.watcher_count(), 2, "only the dead one is gone");
    assert!(w.frames.0.borrow().dropped.contains(&dead));
    assert!(!w.frames.0.borrow().dropped.contains(&full));
    assert_eq!(w.frames.0.borrow().sent.len(), 1, "only the live channel heard it");
}

#[test]
fn a_gone_client_loses_its_subscription() {
    let mut w = world();
    let ch = w.frames.blank();
    watch(&mut w, USER, 0, ch);
    w.keys.disconnected(USER);
    assert_eq!(w.keys.watcher_count(), 0);
    assert!(w.frames.0.borrow().dropped.contains(&ch));
    revoke_app(&mut w);
    assert!(w.frames.0.borrow().sent.is_empty());
}

#[test]
fn the_watcher_table_is_bounded_and_a_void_channel_is_refused() {
    let mut w = world();
    assert_eq!(watch(&mut w, USER, 0, VOID_CAP), KEYS_E_BAD_FRAME);
    for badge in 0..crate::core::MAX_WATCHERS as u64 {
        let ch = w.frames.blank();
        assert_eq!(watch(&mut w, 100 + badge, 0, ch), KEYS_OK);
    }
    let extra = w.frames.blank();
    assert_eq!(watch(&mut w, 999, 0, extra), KEYS_E_FULL);
    assert!(w.frames.0.borrow().dropped.contains(&extra), "a refused channel is closed");
    // A client already in the table may still replace its own.
    let again = w.frames.blank();
    assert_eq!(watch(&mut w, 100, 0, again), KEYS_OK);
}

// -- workers ----------------------------------------------------------------

use crate::serve::{KeysHandler, Lanes};
use nomad::server::{Handler, Reply, ReplyToken};

/// Lanes that run their jobs when the test says so.
#[derive(Default)]
struct QueueLanes {
    queued: std::collections::VecDeque<crate::core::Job>,
    done: std::collections::VecDeque<crate::core::Done>,
    capacity: usize,
}

#[derive(Clone, Default)]
struct SharedLanes(Rc<std::cell::RefCell<QueueLanes>>);

impl SharedLanes {
    fn with_capacity(n: usize) -> Self {
        let l = SharedLanes::default();
        l.0.borrow_mut().capacity = n;
        l
    }
    fn run_all(&self) {
        let mut l = self.0.borrow_mut();
        while let Some(job) = l.queued.pop_front() {
            let done = job.run();
            l.done.push_back(done);
        }
    }
}

impl Lanes for SharedLanes {
    fn submit(&mut self, job: crate::core::Job) -> Result<(), crate::core::Job> {
        let mut l = self.0.borrow_mut();
        if l.queued.len() >= l.capacity {
            return Err(job);
        }
        l.queued.push_back(job);
        Ok(())
    }
    fn take(&mut self) -> Option<crate::core::Done> {
        self.0.borrow_mut().done.pop_front()
    }
}

fn sync_data(r: &Reply) -> [u64; 4] {
    match r {
        Reply::Sync { data, .. } => *data,
        _ => panic!("not a sync reply"),
    }
}

#[test]
fn a_verification_goes_to_a_worker_and_its_reply_comes_later() {
    let mut w = world();
    let lanes = SharedLanes::with_capacity(8);
    let f = verify_frame(&msg(1), &kp(2), &id(&kp(2)).0, &[]);
    let cap = w.frames.put(&f);
    let mut h = KeysHandler::new(&mut w.keys, Some(Box::new(lanes.clone())));
    let token = ReplyToken::for_test(1, 1);
    let r = h.request_token(token, USER, [KEYS_OP_VERIFY, 5, KEYS_PURPOSE_APP_SIGN, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]);
    assert!(matches!(r, Reply::Deferred));
    assert_eq!(h.pending(), 1);
    assert!(h.take_completed().is_none(), "the worker has not run yet");
    lanes.run_all();
    let (t, reply) = h.take_completed().expect("completed");
    assert_eq!(t.conn(), 1);
    let d = sync_data(&reply);
    assert_eq!((d[0], d[1]), (5, KEYS_OK));
    assert_eq!(h.pending(), 0);
    assert!(h.take_completed().is_none());
}

#[test]
fn quick_words_answer_at_once_and_the_gate_rides_a_worker() {
    let mut w = world();
    let lanes = SharedLanes::with_capacity(8);
    let rec = w.frames.put(&gate_record(&kp(2), 1, 2));
    let mut h = KeysHandler::new(&mut w.keys, Some(Box::new(lanes.clone())));
    let r = h.request_token(ReplyToken::for_test(1, 1), USER, [KEYS_OP_EPOCH, 3, 0, 0], [VOID_CAP; 4]);
    assert_eq!(sync_data(&r)[1], KEYS_OK);
    assert_eq!(h.pending(), 0);
    let r = h.request_token(
        ReplyToken::for_test(2, 2),
        permabi::PM_GATE_BRAND,
        [permabi::PM_OP_AUTHORIZE, 4, 0, 0],
        [rec, VOID_CAP, VOID_CAP, VOID_CAP],
    );
    assert!(matches!(r, Reply::Deferred));
    lanes.run_all();
    let (_, reply) = h.take_completed().unwrap();
    assert_eq!(sync_data(&reply), [4, permabi::PM_OK, permabi::PM_AUTH_VERIFIED, 0]);
}

#[test]
fn a_full_queue_is_served_on_the_front() {
    let mut w = world();
    let lanes = SharedLanes::with_capacity(0);
    let f = verify_frame(&msg(1), &kp(2), &id(&kp(2)).0, &[]);
    let cap = w.frames.put(&f);
    let mut h = KeysHandler::new(&mut w.keys, Some(Box::new(lanes)));
    let r = h.request_token(ReplyToken::for_test(1, 1), USER, [KEYS_OP_VERIFY, 6, 1, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]);
    assert_eq!(sync_data(&r)[1], KEYS_OK);
    assert_eq!(h.pending(), 0);
}

#[test]
fn no_workers_means_the_front_verifies() {
    let mut w = world();
    let f = verify_frame(&msg(1), &kp(2), &id(&kp(2)).0, &[]);
    let cap = w.frames.put(&f);
    let mut h = KeysHandler::new(&mut w.keys, None);
    let r = h.request_token(ReplyToken::for_test(1, 1), USER, [KEYS_OP_VERIFY, 6, 1, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]);
    assert_eq!(sync_data(&r)[1], KEYS_OK);
    assert!(h.take_completed().is_none());
}

#[test]
fn a_job_finishes_under_the_snapshot_it_was_received_under() {
    let mut w = world();
    let lanes = SharedLanes::with_capacity(8);
    let f = verify_frame(&msg(1), &kp(2), &id(&kp(2)).0, &[]);
    let cap = w.frames.put(&f);
    let short = id(&kp(2)).short();
    let mut h = KeysHandler::new(&mut w.keys, Some(Box::new(lanes.clone())));
    let r = h.request_token(ReplyToken::for_test(1, 1), USER, [KEYS_OP_VERIFY, 7, 1, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]);
    assert!(matches!(r, Reply::Deferred));
    // The anchor is revoked while the job waits: a request received
    // before the revocation completes before it (epoch 1), and the next
    // request sees the revocation.
    let r = h.request_token(ReplyToken::for_test(2, 2), ADMIN, [KEYS_OP_ANCHOR_REVOKE, 8, short, 0], [VOID_CAP; 4]);
    assert_eq!(sync_data(&r)[1], KEYS_OK);
    lanes.run_all();
    let (_, reply) = h.take_completed().unwrap();
    let d = sync_data(&reply);
    assert_eq!((d[1], d[2]), (KEYS_OK, 1));
}

#[test]
fn jobs_run_on_real_threads_and_share_the_cache() {
    crate::sync::set_threaded();
    let mut w = world();
    let (root, leaf) = (kp(1), kp(21));
    let lc = cert(&root, &leaf, purpose::APP_SIGN, 0);
    // Prepare many jobs on the front, run them on threads.
    let mut jobs = Vec::new();
    for n in 0..24u8 {
        let f = verify_frame(&msg(n), &leaf, &[0; 32], &[lc]);
        let cap = w.frames.put(&f);
        match w.keys.prepare(USER, [KEYS_OP_VERIFY, n as u64, 1, 1], [cap, VOID_CAP, VOID_CAP, VOID_CAP]) {
            crate::core::Prepared::Job(j) => jobs.push(j),
            _ => panic!("a verification is a job"),
        }
    }
    let handles: Vec<_> = jobs.into_iter().map(|j| std::thread::spawn(move || j.run())).collect();
    let mut ok = 0;
    for h in handles {
        let d = h.join().unwrap();
        assert_eq!(d.answer.data[1], KEYS_OK);
        ok += 1;
    }
    assert_eq!(ok, 24);
    // The chain was verified a few times at most (races on a cold cache),
    // and served from the cache otherwise.
    assert!(w.keys.cache_hits() >= 1, "hits: {}", w.keys.cache_hits());
}
