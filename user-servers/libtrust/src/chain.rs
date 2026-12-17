//! Chain verification: leaf → CA intermediates → an anchor.

use crate::cert::Cert;
use crate::id::{purpose, KeyId, ALG_ED25519};
use crate::TrustError;

/// The longest path of CA intermediates (a leaf, up to this many
/// intermediates, then the anchor).
pub const MAX_CHAIN: usize = 6;

/// A trust anchor: a key the system trusts without a certificate (a
/// root from the boot pack, a signed addition, the dev key).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub id: KeyId,
    pub alg: u16,
    pub pubkey: [u8; 32],
    /// What the anchor may certify. `CA` is required to issue at all.
    pub purpose: u32,
    /// Nanoseconds since 1601; 0 never expires.
    pub not_after: u64,
    /// CA intermediates the anchor allows below it (255: no limit).
    pub path_len: u8,
}

impl Anchor {
    /// An Ed25519 anchor; the id is the key's fingerprint.
    pub fn ed25519(pubkey: [u8; 32], purpose: u32, not_after: u64, path_len: u8) -> Anchor {
        Anchor { id: KeyId::of(ALG_ED25519, &pubkey), alg: ALG_ED25519, pubkey, purpose, not_after, path_len }
    }
}

/// The revocation set. The server answers from its snapshot.
pub trait Revocations {
    fn is_revoked(&self, id: &KeyId) -> bool;
}

/// Nothing revoked.
pub struct NoRevocations;
impl Revocations for NoRevocations {
    fn is_revoked(&self, _: &KeyId) -> bool {
        false
    }
}

/// A plain list (tests, small deployments).
pub struct RevokedList<'a>(pub &'a [KeyId]);
impl Revocations for RevokedList<'_> {
    fn is_revoked(&self, id: &KeyId) -> bool {
        self.0.contains(id)
    }
}

/// What a verdict is relative to.
pub struct Context<'a> {
    /// Nanoseconds since 1601.
    pub now: u64,
    /// Clock skew tolerated at both ends of a validity window (HLFS
    /// tokens use ±30 s).
    pub skew: u64,
    /// The developer mode: anchors holding `DEV` count only if on.
    pub dev_mode: bool,
    pub revoked: &'a dyn Revocations,
}

/// The verdict for a good chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    pub leaf: KeyId,
    pub root: KeyId,
    /// The purposes the whole path allows (the intersection).
    pub allowed: u32,
    /// CA intermediates between the leaf and the anchor.
    pub depth: usize,
    /// The earliest `not_after` on the path (0: none had one).
    pub valid_until: u64,
    /// The path ends at an anchor that holds `DEV`: the verdict stands
    /// only while the developer mode is on (the caller may show it).
    pub via_dev: bool,
}

fn in_window(ctx: &Context, not_before: u64, not_after: u64) -> Result<(), TrustError> {
    if not_after == 0 {
        return Err(TrustError::Expired);
    }
    if ctx.now.saturating_add(ctx.skew) < not_before {
        return Err(TrustError::NotYetValid);
    }
    if ctx.now > not_after.saturating_add(ctx.skew) {
        return Err(TrustError::Expired);
    }
    Ok(())
}

/// Is the anchor in force right now?
pub fn anchor_active(ctx: &Context, a: &Anchor) -> bool {
    if a.alg != ALG_ED25519 || ctx.revoked.is_revoked(&a.id) {
        return false;
    }
    if a.purpose & purpose::DEV != 0 && !ctx.dev_mode {
        return false;
    }
    a.not_after == 0 || ctx.now <= a.not_after.saturating_add(ctx.skew)
}

/// The purposes of an active anchor with this short id (TRUST_QUERY).
pub fn anchor_purposes(ctx: &Context, anchors: &[Anchor], short: u64) -> Option<u32> {
    anchors.iter().find(|a| a.id.short() == short && anchor_active(ctx, a)).map(|a| a.purpose)
}

fn check_cert(ctx: &Context, c: &Cert) -> Result<(), TrustError> {
    if c.alg != ALG_ED25519 {
        return Err(TrustError::BadAlg);
    }
    if !c.subject_matches() {
        return Err(TrustError::BadSignature);
    }
    in_window(ctx, c.not_before, c.not_after)?;
    if ctx.revoked.is_revoked(&c.subject_id) {
        return Err(TrustError::Revoked);
    }
    Ok(())
}

fn tighten(valid_until: u64, not_after: u64) -> u64 {
    if not_after == 0 {
        valid_until
    } else if valid_until == 0 {
        not_after
    } else {
        valid_until.min(not_after)
    }
}

/// A message signed by an anchor itself (no certificate): the shape
/// of every sidecar signed with the build's app key. The anchor must
/// be in force and hold all of `want`; it need not hold `CA`, an
/// anchor is a trust point for its own signatures.
pub fn verify_anchor_direct(
    ctx: &Context,
    anchors: &[Anchor],
    signer: &KeyId,
    want: u32,
    msg: &[u8],
    sig: &[u8; 64],
) -> Result<Verified, TrustError> {
    let a = anchors.iter().find(|a| a.id == *signer).ok_or(TrustError::NoAnchor)?;
    if !anchor_active(ctx, a) {
        return Err(if ctx.revoked.is_revoked(&a.id) { TrustError::Revoked } else { TrustError::NoAnchor });
    }
    if a.purpose & want != want {
        return Err(TrustError::PurposeDenied);
    }
    crate::cert::verify_ed25519(&a.pubkey, msg, sig)?;
    Ok(Verified {
        leaf: a.id,
        root: a.id,
        allowed: a.purpose,
        depth: 0,
        valid_until: a.not_after,
        via_dev: a.purpose & purpose::DEV != 0,
    })
}

/// A message signed by some anchor, which one the signer does not say
/// (the shape of the loader's gate frame: digests and a signature, no
/// signer name). Every active anchor that holds `want` is tried; the
/// first whose key verifies wins. Few anchors, so the cost is a few
/// verifications.
pub fn verify_any_anchor(
    ctx: &Context,
    anchors: &[Anchor],
    want: u32,
    msg: &[u8],
    sig: &[u8; 64],
) -> Result<Verified, TrustError> {
    let mut held = false;
    let mut any = false;
    for a in anchors {
        if !anchor_active(ctx, a) {
            continue;
        }
        any = true;
        if a.purpose & want != want {
            continue;
        }
        held = true;
        if let Ok(v) = verify_anchor_direct(ctx, anchors, &a.id, want, msg, sig) {
            return Ok(v);
        }
    }
    Err(if !any {
        TrustError::NoAnchor
    } else if !held {
        TrustError::PurposeDenied
    } else {
        TrustError::BadSignature
    })
}

/// Verifies `leaf` against the anchors, through `chain` (the
/// intermediates, in any order), for the purposes in `want`.
pub fn verify_chain(
    ctx: &Context,
    anchors: &[Anchor],
    leaf: &Cert,
    chain: &[Cert],
    want: u32,
) -> Result<Verified, TrustError> {
    check_cert(ctx, leaf)?;
    let mut cur = leaf;
    let mut allowed = leaf.purpose;
    let mut valid_until = tighten(0, leaf.not_after);
    // CA intermediates already passed (below the next issuer).
    let mut below = 0usize;

    loop {
        // The issuer is an anchor: the end of the path.
        if let Some(a) = anchors.iter().find(|a| a.id == cur.issuer_id) {
            // An inactive anchor (revoked, expired, a dev key with the
            // mode off) is not a trust point, and not a way around: no
            // falling through to a chain certificate with the same id.
            if !anchor_active(ctx, a) {
                return Err(if ctx.revoked.is_revoked(&a.id) { TrustError::Revoked } else { TrustError::NoAnchor });
            }
            if a.purpose & purpose::CA == 0 {
                return Err(TrustError::NotCa);
            }
            if a.path_len != 255 && below > a.path_len as usize {
                return Err(TrustError::NotCa);
            }
            cur.verify_signature(&a.pubkey)?;
            allowed &= a.purpose;
            valid_until = tighten(valid_until, a.not_after);
            if allowed & want != want {
                return Err(TrustError::PurposeDenied);
            }
            return Ok(Verified {
                leaf: leaf.subject_id,
                root: a.id,
                allowed,
                depth: below,
                valid_until,
                via_dev: a.purpose & purpose::DEV != 0,
            });
        }

        // Otherwise a CA intermediate from the supplied chain.
        let next = chain.iter().find(|c| c.subject_id == cur.issuer_id).ok_or(TrustError::NoAnchor)?;
        if below >= MAX_CHAIN {
            return Err(TrustError::ChainTooDeep);
        }
        check_cert(ctx, next)?;
        if next.purpose & purpose::CA == 0 || below > next.path_len as usize {
            return Err(TrustError::NotCa);
        }
        cur.verify_signature(&next.pubkey)?;
        allowed &= next.purpose;
        valid_until = tighten(valid_until, next.not_after);
        cur = next;
        below += 1;
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    pub const SEC: u64 = 1_000_000_000;
    pub const NOW: u64 = 1_000_000 * SEC;

    pub fn kp(n: u8) -> KeyPair {
        KeyPair::from_seed(Seed::new([n; 32]))
    }

    pub fn pubkey(k: &KeyPair) -> [u8; 32] {
        *k.pk
    }

    pub fn id(k: &KeyPair) -> KeyId {
        KeyId::of(ALG_ED25519, &pubkey(k))
    }

    pub fn ctx<'a>(revoked: &'a dyn Revocations) -> Context<'a> {
        Context { now: NOW, skew: 30 * SEC, dev_mode: false, revoked }
    }

    /// A cert for `subject`, signed by `issuer`, valid around NOW.
    pub fn cert(issuer: &KeyPair, subject: &KeyPair, purpose: u32, path_len: u8) -> Cert {
        let mut c = Cert::unsigned(id(issuer), pubkey(subject), purpose, NOW - 100 * SEC, NOW + 100 * SEC, path_len);
        c.sign(&issuer.sk);
        c
    }

    pub fn root_anchor(k: &KeyPair, purpose: u32) -> Anchor {
        Anchor::ed25519(pubkey(k), purpose, 0, 255)
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;

    const ROOT_ALL: u32 = purpose::ALL & !purpose::DEV;

    #[test]
    fn leaf_signed_by_the_anchor() {
        let (root, leaf) = (kp(1), kp(2));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        let c = cert(&root, &leaf, purpose::APP_SIGN, 0);
        let v = verify_chain(&ctx(&NoRevocations), &anchors, &c, &[], purpose::APP_SIGN).unwrap();
        assert_eq!(v.root, id(&root));
        assert_eq!(v.leaf, id(&leaf));
        assert_eq!(v.depth, 0);
        assert_eq!(v.allowed, purpose::APP_SIGN);
        assert_eq!(v.valid_until, NOW + 100 * SEC);
    }

    #[test]
    fn through_an_intermediate() {
        let (root, ca, leaf) = (kp(1), kp(2), kp(3));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        let mid = cert(&root, &ca, purpose::CA | purpose::APP_SIGN, 1);
        let c = cert(&ca, &leaf, purpose::APP_SIGN, 0);
        let v = verify_chain(&ctx(&NoRevocations), &anchors, &c, &[mid], purpose::APP_SIGN).unwrap();
        assert_eq!(v.depth, 1);
        assert_eq!(v.root, id(&root));
    }

    #[test]
    fn an_issuer_cannot_grant_more_than_it_holds() {
        let (root, ca, leaf) = (kp(1), kp(2), kp(3));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        // The CA may sign apps only; its leaf claims tokens too.
        let mid = cert(&root, &ca, purpose::CA | purpose::APP_SIGN, 1);
        let c = cert(&ca, &leaf, purpose::APP_SIGN | purpose::TOKEN_ISSUE, 0);
        let ctx = ctx(&NoRevocations);
        let v = verify_chain(&ctx, &anchors, &c, &[mid], purpose::APP_SIGN).unwrap();
        assert_eq!(v.allowed & purpose::TOKEN_ISSUE, 0);
        assert_eq!(
            verify_chain(&ctx, &anchors, &c, &[mid], purpose::TOKEN_ISSUE),
            Err(TrustError::PurposeDenied)
        );
    }

    #[test]
    fn the_anchor_bounds_the_purposes_too() {
        let (root, leaf) = (kp(1), kp(2));
        let anchors = [root_anchor(&root, purpose::CA | purpose::TOKEN_ISSUE)];
        let c = cert(&root, &leaf, purpose::APP_SIGN, 0);
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &anchors, &c, &[], purpose::APP_SIGN),
            Err(TrustError::PurposeDenied)
        );
    }

    #[test]
    fn an_intermediate_without_ca_cannot_issue() {
        let (root, mid_k, leaf) = (kp(1), kp(2), kp(3));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        let mid = cert(&root, &mid_k, purpose::APP_SIGN, 3);
        let c = cert(&mid_k, &leaf, purpose::APP_SIGN, 0);
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &anchors, &c, &[mid], purpose::APP_SIGN),
            Err(TrustError::NotCa)
        );
    }

    #[test]
    fn path_len_bounds_the_ca_levels_below() {
        let (root, a, b, leaf) = (kp(1), kp(2), kp(3), kp(4));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        // A allows no CA below it, but B is a CA below A.
        let ca_a = cert(&root, &a, purpose::CA | purpose::APP_SIGN, 0);
        let ca_b = cert(&a, &b, purpose::CA | purpose::APP_SIGN, 0);
        let c = cert(&b, &leaf, purpose::APP_SIGN, 0);
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &anchors, &c, &[ca_a, ca_b], purpose::APP_SIGN),
            Err(TrustError::NotCa)
        );
        // With path_len 1 on A it passes.
        let ca_a = cert(&root, &a, purpose::CA | purpose::APP_SIGN, 1);
        let ca_b = cert(&a, &b, purpose::CA | purpose::APP_SIGN, 0);
        let c = cert(&b, &leaf, purpose::APP_SIGN, 0);
        let v = verify_chain(&ctx(&NoRevocations), &anchors, &c, &[ca_b, ca_a], purpose::APP_SIGN).unwrap();
        assert_eq!(v.depth, 2);
    }

    #[test]
    fn anchor_path_len_counts_too() {
        let (root, a, leaf) = (kp(1), kp(2), kp(3));
        let mut anchor = root_anchor(&root, ROOT_ALL);
        anchor.path_len = 0;
        let ca = cert(&root, &a, purpose::CA | purpose::APP_SIGN, 0);
        let c = cert(&a, &leaf, purpose::APP_SIGN, 0);
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &[anchor], &c, &[ca], purpose::APP_SIGN),
            Err(TrustError::NotCa)
        );
    }

    #[test]
    fn validity_window_and_skew() {
        let (root, leaf) = (kp(1), kp(2));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        let ctx0 = ctx(&NoRevocations);

        let mut late = Cert::unsigned(id(&root), pubkey(&leaf), purpose::APP_SIGN, NOW - 200 * SEC, NOW - 100 * SEC, 0);
        late.sign(&root.sk);
        assert_eq!(verify_chain(&ctx0, &anchors, &late, &[], purpose::APP_SIGN), Err(TrustError::Expired));

        let mut early = Cert::unsigned(id(&root), pubkey(&leaf), purpose::APP_SIGN, NOW + 100 * SEC, NOW + 200 * SEC, 0);
        early.sign(&root.sk);
        assert_eq!(verify_chain(&ctx0, &anchors, &early, &[], purpose::APP_SIGN), Err(TrustError::NotYetValid));

        // Inside the skew at both ends.
        let mut edge_a = Cert::unsigned(id(&root), pubkey(&leaf), purpose::APP_SIGN, NOW + 10 * SEC, NOW + 100 * SEC, 0);
        edge_a.sign(&root.sk);
        assert!(verify_chain(&ctx0, &anchors, &edge_a, &[], purpose::APP_SIGN).is_ok());
        let mut edge_b = Cert::unsigned(id(&root), pubkey(&leaf), purpose::APP_SIGN, NOW - 100 * SEC, NOW - 10 * SEC, 0);
        edge_b.sign(&root.sk);
        assert!(verify_chain(&ctx0, &anchors, &edge_b, &[], purpose::APP_SIGN).is_ok());

        // A zero not_after is never valid on a certificate.
        let mut zero = Cert::unsigned(id(&root), pubkey(&leaf), purpose::APP_SIGN, 0, 0, 0);
        zero.sign(&root.sk);
        assert_eq!(verify_chain(&ctx0, &anchors, &zero, &[], purpose::APP_SIGN), Err(TrustError::Expired));
    }

    #[test]
    fn valid_until_is_the_earliest_end() {
        let (root, ca, leaf) = (kp(1), kp(2), kp(3));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        let mut mid = Cert::unsigned(id(&root), pubkey(&ca), purpose::CA | purpose::APP_SIGN, NOW - SEC, NOW + 50 * SEC, 1);
        mid.sign(&root.sk);
        let c = cert(&ca, &leaf, purpose::APP_SIGN, 0);
        let v = verify_chain(&ctx(&NoRevocations), &anchors, &c, &[mid], purpose::APP_SIGN).unwrap();
        assert_eq!(v.valid_until, NOW + 50 * SEC);
    }

    #[test]
    fn revocation_of_any_link() {
        let (root, ca, leaf) = (kp(1), kp(2), kp(3));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        let mid = cert(&root, &ca, purpose::CA | purpose::APP_SIGN, 1);
        let c = cert(&ca, &leaf, purpose::APP_SIGN, 0);
        for who in [id(&leaf), id(&ca)] {
            let list = [who];
            let r = RevokedList(&list);
            assert_eq!(
                verify_chain(&ctx(&r), &anchors, &c, &[mid], purpose::APP_SIGN),
                Err(TrustError::Revoked)
            );
        }
        // A revoked anchor: no trust point left.
        let list = [id(&root)];
        let r = RevokedList(&list);
        assert_eq!(
            verify_chain(&ctx(&r), &anchors, &c, &[mid], purpose::APP_SIGN),
            Err(TrustError::Revoked)
        );
    }

    #[test]
    fn unknown_issuer_and_bad_signatures_fail_closed() {
        let (root, other, leaf) = (kp(1), kp(9), kp(2));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        let stranger = cert(&other, &leaf, purpose::APP_SIGN, 0);
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &anchors, &stranger, &[], purpose::APP_SIGN),
            Err(TrustError::NoAnchor)
        );
        // Tamper a signed field after signing.
        let mut c = cert(&root, &leaf, purpose::APP_SIGN, 0);
        c.purpose |= purpose::TOKEN_ISSUE;
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &anchors, &c, &[], purpose::APP_SIGN),
            Err(TrustError::BadSignature)
        );
        // A subject id that is not the key's fingerprint.
        let mut d = cert(&root, &leaf, purpose::APP_SIGN, 0);
        d.subject_id = id(&root);
        d.sign(&root.sk);
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &anchors, &d, &[], purpose::APP_SIGN),
            Err(TrustError::BadSignature)
        );
        // An unknown algorithm.
        let mut e = cert(&root, &leaf, purpose::APP_SIGN, 0);
        e.alg = 9;
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &anchors, &e, &[], purpose::APP_SIGN),
            Err(TrustError::BadAlg)
        );
    }

    #[test]
    fn dev_anchor_counts_only_in_dev_mode() {
        let (dev, leaf) = (kp(5), kp(2));
        let anchors = [root_anchor(&dev, purpose::CA | purpose::APP_SIGN | purpose::DEV)];
        let c = cert(&dev, &leaf, purpose::APP_SIGN, 0);
        let off = ctx(&NoRevocations);
        assert_eq!(verify_chain(&off, &anchors, &c, &[], purpose::APP_SIGN), Err(TrustError::NoAnchor));
        let on = Context { dev_mode: true, ..ctx(&NoRevocations) };
        assert!(verify_chain(&on, &anchors, &c, &[], purpose::APP_SIGN).is_ok());
        // TRUST_QUERY follows the same switch.
        assert_eq!(anchor_purposes(&off, &anchors, anchors[0].id.short()), None);
        assert!(anchor_purposes(&on, &anchors, anchors[0].id.short()).is_some());
    }

    #[test]
    fn an_expired_anchor_is_not_a_trust_point() {
        let (root, leaf) = (kp(1), kp(2));
        let mut a = root_anchor(&root, ROOT_ALL);
        a.not_after = NOW - 100 * SEC;
        let c = cert(&root, &leaf, purpose::APP_SIGN, 0);
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &[a], &c, &[], purpose::APP_SIGN),
            Err(TrustError::NoAnchor)
        );
    }

    #[test]
    fn too_deep_a_path_is_refused() {
        // MAX_CHAIN + 1 intermediates.
        let keys: std::vec::Vec<_> = (1..=(MAX_CHAIN as u8 + 3)).map(kp).collect();
        let anchors = [root_anchor(&keys[0], ROOT_ALL)];
        let mut chain = std::vec::Vec::new();
        for i in 1..=MAX_CHAIN + 1 {
            chain.push(cert(&keys[i - 1], &keys[i], purpose::CA | purpose::APP_SIGN, 255));
        }
        let leaf_k = &keys[MAX_CHAIN + 2];
        let leaf = cert(&keys[MAX_CHAIN + 1], leaf_k, purpose::APP_SIGN, 0);
        assert_eq!(
            verify_chain(&ctx(&NoRevocations), &anchors, &leaf, &chain, purpose::APP_SIGN),
            Err(TrustError::ChainTooDeep)
        );
    }

    #[test]
    fn anchor_direct_signature() {
        let (app, other) = (kp(1), kp(2));
        let anchors = [root_anchor(&app, purpose::APP_SIGN | purpose::CA)];
        let msg = [7u8; 64];
        let sig = *app.sk.sign(&msg, None);
        let c = ctx(&NoRevocations);
        let v = verify_anchor_direct(&c, &anchors, &id(&app), purpose::APP_SIGN, &msg, &sig).unwrap();
        assert_eq!(v.root, id(&app));
        assert!(!v.via_dev);
        // Another message, another signer, another purpose, a stranger.
        assert_eq!(
            verify_anchor_direct(&c, &anchors, &id(&app), purpose::APP_SIGN, &[8u8; 64], &sig),
            Err(TrustError::BadSignature)
        );
        let theirs = *other.sk.sign(&msg, None);
        assert_eq!(
            verify_anchor_direct(&c, &anchors, &id(&app), purpose::APP_SIGN, &msg, &theirs),
            Err(TrustError::BadSignature)
        );
        assert_eq!(
            verify_anchor_direct(&c, &anchors, &id(&app), purpose::TOKEN_ISSUE, &msg, &sig),
            Err(TrustError::PurposeDenied)
        );
        assert_eq!(
            verify_anchor_direct(&c, &anchors, &id(&other), purpose::APP_SIGN, &msg, &theirs),
            Err(TrustError::NoAnchor)
        );
        // Revoked.
        let list = [id(&app)];
        let r = RevokedList(&list);
        assert_eq!(
            verify_anchor_direct(&ctx(&r), &anchors, &id(&app), purpose::APP_SIGN, &msg, &sig),
            Err(TrustError::Revoked)
        );
    }

    #[test]
    fn anchor_direct_dev_key_follows_the_mode() {
        let dev = kp(5);
        let anchors = [root_anchor(&dev, purpose::APP_SIGN | purpose::DEV)];
        let msg = [1u8; 64];
        let sig = *dev.sk.sign(&msg, None);
        let off = ctx(&NoRevocations);
        assert_eq!(
            verify_anchor_direct(&off, &anchors, &id(&dev), purpose::APP_SIGN, &msg, &sig),
            Err(TrustError::NoAnchor)
        );
        let on = Context { dev_mode: true, ..ctx(&NoRevocations) };
        let v = verify_anchor_direct(&on, &anchors, &id(&dev), purpose::APP_SIGN, &msg, &sig).unwrap();
        assert!(v.via_dev);
    }

    #[test]
    fn an_unnamed_signer_is_found_among_the_anchors() {
        let (a, b, c) = (kp(1), kp(2), kp(3));
        let anchors = [
            root_anchor(&a, purpose::TOKEN_ISSUE),
            root_anchor(&b, purpose::APP_SIGN | purpose::CA),
            root_anchor(&c, purpose::APP_SIGN | purpose::DEV),
        ];
        let msg = [4u8; 64];
        let off = ctx(&NoRevocations);
        // b signs: found past an anchor that lacks the purpose.
        let v = verify_any_anchor(&off, &anchors, purpose::APP_SIGN, &msg, &b.sk.sign(&msg, None)).unwrap();
        assert_eq!(v.root, id(&b));
        // c is dormant while the mode is off, a lacks the purpose.
        let sig = *c.sk.sign(&msg, None);
        assert_eq!(verify_any_anchor(&off, &anchors, purpose::APP_SIGN, &msg, &sig), Err(TrustError::BadSignature));
        let on = Context { dev_mode: true, ..ctx(&NoRevocations) };
        assert!(verify_any_anchor(&on, &anchors, purpose::APP_SIGN, &msg, &sig).unwrap().via_dev);
        // A stranger, and a purpose nobody holds.
        let sig = *kp(9).sk.sign(&msg, None);
        assert_eq!(verify_any_anchor(&off, &anchors, purpose::APP_SIGN, &msg, &sig), Err(TrustError::BadSignature));
        assert_eq!(
            verify_any_anchor(&off, &anchors, purpose::LICENSE_ISSUE, &msg, &sig),
            Err(TrustError::PurposeDenied)
        );
        // No anchors at all.
        assert_eq!(verify_any_anchor(&off, &[], purpose::APP_SIGN, &msg, &sig), Err(TrustError::NoAnchor));
    }

    #[test]
    fn via_dev_is_reported_through_a_chain() {
        let (dev, leaf) = (kp(5), kp(2));
        let anchors = [root_anchor(&dev, purpose::CA | purpose::APP_SIGN | purpose::DEV)];
        let c = cert(&dev, &leaf, purpose::APP_SIGN, 0);
        let on = Context { dev_mode: true, ..ctx(&NoRevocations) };
        assert!(verify_chain(&on, &anchors, &c, &[], purpose::APP_SIGN).unwrap().via_dev);
    }

    #[test]
    fn a_cycle_in_the_chain_ends() {
        // Two certificates that name each other as issuer.
        let (a, b, leaf, root) = (kp(2), kp(3), kp(4), kp(1));
        let anchors = [root_anchor(&root, ROOT_ALL)];
        let ca = cert(&b, &a, purpose::CA | purpose::APP_SIGN, 255);
        let cb = cert(&a, &b, purpose::CA | purpose::APP_SIGN, 255);
        let c = cert(&a, &leaf, purpose::APP_SIGN, 0);
        let r = verify_chain(&ctx(&NoRevocations), &anchors, &c, &[ca, cb], purpose::APP_SIGN);
        assert!(matches!(r, Err(TrustError::ChainTooDeep) | Err(TrustError::NotCa)));
    }
}
