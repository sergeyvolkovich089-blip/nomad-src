//! PERMGATE — the loader split's shared half (docs/servers.md §14, the
//! iter-14 round): the one record both sides of the gate speak, and
//! the verdict machinery itself.
//!
//! ## The split (one paragraph)
//!
//! SRV.Perm was two servers in one body: the **authorization** half
//! (the detached-signature gate, the key custody) and the **loading**
//! half (the manifest parse, the suspended load, the endowment mints,
//! the registry, the argv/respawn/wait words). Iteration 14 splits it:
//! **SRV.Exec** is the loader that speaks PM_ABI's process words (the
//! door the clients always knew — "psrv"), and **SRV.Perm** is the
//! authorization server that answers one word: `PM_OP_AUTHORIZE` (the
//! gate's verdict over this crate's frame). This crate is the record
//! both sides share, so the verdict's meaning cannot drift between
//! them: the frame's layout, the verdict vocabulary, the local gate.
//!
//! ## The AUTHORIZE frame (one page, a fixed 128-byte head)
//!
//! The loader computes the image digest **as it reads the image** (the
//! digest of the very bytes the load would map), the manifest digest
//! out of the sidecar text it parsed, and the 64-byte signature tail;
//! it writes the three into one frame — `[image digest 32 ‖ manifest
//! digest 32 ‖ signature 64]` — and conveys the frame's reference with
//! the `PM_OP_AUTHORIZE` request. The gate answers the verdict. The
//! signed message is `SHA-256(image bytes) || SHA-256(manifest text)`:
//! the signature covers the program **and its permission declaration**
//! (a swapped manifest cannot widen the grants — it breaks the
//! signature). The verdict is asked **before the first map** (§3.3 of
//! the link design — no unsigned byte reaches a task's address space).
//!
//! ## [`GateOracle`] — the seam the loader consults
//!
//! The loader's verdict source is a seam, not a name: the real
//! composition arms the **remote gate** (SRV.Perm's door — the
//! `PM_OP_AUTHORIZE` round-trip), the perm-less dev world and the host
//! tests arm the **local gate** ([`LocalGate`] — the compiled-in dev
//! key or the facts' key, `perm.signcheck = off` the documented dev
//! mode). The pipeline never knows which; the order is pinned either
//! way: digest, verdict, then the first map.

#![no_std]

/// The verdict, as the pipeline's verifier spell words it (the old
/// srv-link `Admit`'s own vocabulary — the seam's contract).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The signature verified against the configured key.
    Admitted,
    /// The gate is off (`perm.signcheck = off`): the launch proceeds
    /// unverified, the reply says so.
    Unsigned,
    /// The signature refused (wrong key, tampered bytes, no tail) — or
    /// the consult itself failed closed (a dead gate is a refusal,
    /// never a silent pass).
    Refused,
}

// ---------------------------------------------------------------------------
// The frame's layout (the record both sides share)
// ---------------------------------------------------------------------------

/// The AUTHORIZE frame's fixed length: `[image digest ‖ manifest
/// digest ‖ signature]` = 32 + 32 + 64 bytes, the head of the conveyed
/// page.
pub const GATE_FRAME_LEN: usize = 128;

/// Where the image digest starts inside the frame.
pub const IMG_DIGEST_OFF: usize = 0;
/// Where the manifest digest starts inside the frame.
pub const MF_DIGEST_OFF: usize = 32;
/// Where the raw Ed25519 signature tail starts inside the frame.
pub const SIG_OFF: usize = 64;

/// The parsed frame — the three words the verdict needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateFrame {
    /// SHA-256 of the image bytes (the message's first half — the
    /// digest of the very bytes the load would map).
    pub image_digest: [u8; 32],
    /// SHA-256 of the manifest text (the message's second half).
    pub manifest_digest: [u8; 32],
    /// The sidecar's 64-byte raw Ed25519 signature tail.
    pub sig: [u8; 64],
}

/// Writes the frame's fixed head into `dst` (the conveyed page's first
/// [`GATE_FRAME_LEN`] bytes — the writer's own mapping, never a grant).
pub fn write_frame(dst: &mut [u8], frame: &GateFrame) {
    if dst.len() < GATE_FRAME_LEN {
        return; // the caller's budget lied; the read side refuses
    }
    dst[IMG_DIGEST_OFF..IMG_DIGEST_OFF + 32].copy_from_slice(&frame.image_digest);
    dst[MF_DIGEST_OFF..MF_DIGEST_OFF + 32].copy_from_slice(&frame.manifest_digest);
    dst[SIG_OFF..SIG_OFF + 64].copy_from_slice(&frame.sig);
}

/// Parses the frame out of the conveyed page's head. `None` — the page
/// cannot hold the record (a lying frame's own refusal; the read side
/// answers the protocol's `PM_E_BAD_HANDLE`).
pub fn parse_frame(src: &[u8]) -> Option<GateFrame> {
    if src.len() < GATE_FRAME_LEN {
        return None;
    }
    let mut frame = GateFrame { image_digest: [0; 32], manifest_digest: [0; 32], sig: [0; 64] };
    frame
        .image_digest
        .copy_from_slice(&src[IMG_DIGEST_OFF..IMG_DIGEST_OFF + 32]);
    frame
        .manifest_digest
        .copy_from_slice(&src[MF_DIGEST_OFF..MF_DIGEST_OFF + 32]);
    frame.sig.copy_from_slice(&src[SIG_OFF..SIG_OFF + 64]);
    Some(frame)
}

// ---------------------------------------------------------------------------
// The local gate (the verdict machinery — SRV.Perm's own, the dev
// world's fallback, the host tests' scripted oracle)
// ---------------------------------------------------------------------------

/// The signature gate's compiled-in dev key — a published test
/// identity (the same stance as the loader's `MANIFEST_PUBKEY`: dev
/// keys are reproducible-loop material, production keys are the
/// owner's and arrive by the facts). Override with `perm.key.w0..w3`.
pub const DEV_PUBKEY: [u8; 32] = [
    0x59, 0x16, 0x8d, 0x46, 0x76, 0x3b, 0x5f, 0xba, 0x1d, 0x0f, 0x1a, 0xa8, 0x54, 0xbc, 0x52,
    0xf2, 0x17, 0xa0, 0x29, 0x7a, 0x59, 0x39, 0x84, 0x46, 0xdf, 0x5c, 0x06, 0x4e, 0x62, 0xb9,
    0x99, 0x41,
];

/// The local gate: the key, the mode, the verdict. This is the whole
/// authorization decision a launch makes before anything maps — held
/// verbatim by SRV.Perm (the server-side authority) and by the
/// perm-less dev composition (the honest fallback, loudly logged).
#[derive(Clone, Copy, Debug)]
pub struct LocalGate {
    /// The verifying key (the facts' words or the dev key).
    pub pubkey: [u8; 32],
    /// `false` = the documented dev mode: every verdict `Unsigned`.
    pub checking: bool,
}

impl LocalGate {
    /// Assembles the gate over its two facts.
    pub const fn new(pubkey: [u8; 32], checking: bool) -> Self {
        Self { pubkey, checking }
    }

    /// The verdict for one signed sidecar: the message is
    /// `image_digest ‖ manifest_digest` (the two SHA-256 halves — the
    /// digests are inputs, computed by the callers that own the bytes:
    /// the loader hashes the image it read, the gate never re-reads
    /// them). `ed25519_compact`'s verify answers `Result`; the error is
    /// the refusal (a wrong key, tampered bytes, a malformed tail).
    pub fn verdict(
        &self,
        image_digest: &[u8; 32],
        manifest_digest: &[u8; 32],
        sig: &[u8; 64],
    ) -> Admit {
        if !self.checking {
            return Admit::Unsigned;
        }
        let mut msg = [0u8; 64];
        msg[..32].copy_from_slice(image_digest);
        msg[32..].copy_from_slice(manifest_digest);
        let key = match ed25519_compact::PublicKey::from_slice(&self.pubkey) {
            Ok(key) => key,
            Err(_) => return Admit::Refused,
        };
        let sig = match ed25519_compact::Signature::from_slice(sig) {
            Ok(sig) => sig,
            Err(_) => return Admit::Refused,
        };
        match key.verify(&msg, &sig) {
            Ok(_) => Admit::Admitted,
            Err(_) => Admit::Refused,
        }
    }
}

// ---------------------------------------------------------------------------
// The oracle seam (the loader's verdict source)
// ---------------------------------------------------------------------------

/// The loader's standing ask — the half the sidecar owns (the manifest
/// digest and the signature tail); the image digest joins at the load
/// itself (the loader hashes the very bytes it read).
#[derive(Clone, Copy, Debug)]
pub struct GateRequest {
    /// SHA-256 of the manifest text (the message's second half).
    pub manifest_digest: [u8; 32],
    /// The sidecar's 64-byte raw signature tail.
    pub sig: [u8; 64],
}

/// The verdict source the load pipeline consults **before the first
/// map**. Two implementations exist: the **remote gate** (SRV.Exec's
/// composition — the `PM_OP_AUTHORIZE` round-trip over SRV.Perm's
/// door, through the server's own session) and the **local gate**
/// ([`LocalGate`] — the perm-less dev world, the host tests' oracle).
/// `&self` with interior mutability where the consult needs it — the
/// single-threaded run loop is the servers' documented world (the
/// owned-caps tables' own stance).
pub trait GateOracle {
    /// The verdict for one launch's ask. A dead or refusing gate is
    /// [`Admit::Refused`] — fail-closed is the seam's own law (an
    /// unreachable gate is not an unsigned pass).
    fn verdict(&self, image_digest: &[u8; 32], ask: &GateRequest) -> Admit;
}

impl GateOracle for LocalGate {
    fn verdict(&self, image_digest: &[u8; 32], ask: &GateRequest) -> Admit {
        LocalGate::verdict(self, image_digest, &ask.manifest_digest, &ask.sig)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    fn signed(img: &[u8], text: &[u8], seed: [u8; 32]) -> ([u8; 32], [u8; 32], [u8; 64]) {
        use ed25519_compact::{KeyPair, Seed};
        use sha2::{Digest, Sha256};
        let kp = KeyPair::from_seed(Seed::new(seed));
        let mut msg = [0u8; 64];
        msg[..32].copy_from_slice(&Sha256::digest(img));
        msg[32..].copy_from_slice(&Sha256::digest(text));
        let sig = kp.sk.sign(&msg, None);
        let sig_bytes: [u8; 64] = sig[..].try_into().unwrap();
        (
            Sha256::digest(img).into(),
            Sha256::digest(text).into(),
            sig_bytes,
        )
    }

    fn key_of(seed: [u8; 32]) -> [u8; 32] {
        use ed25519_compact::{KeyPair, Seed};
        KeyPair::from_seed(Seed::new(seed)).pk[..].try_into().unwrap()
    }

    #[test]
    fn the_frame_round_trips_the_record() {
        let (img, mf, sig) = signed(b"image", b"<app/>", [7u8; 32]);
        let frame = GateFrame { image_digest: img, manifest_digest: mf, sig };
        let mut page = [0u8; 4096];
        write_frame(&mut page, &frame);
        assert_eq!(parse_frame(&page), Some(frame));
        assert_eq!(parse_frame(&page[..127]), None, "a short page holds no record");
        // The layout's own words: the halves sit where the docs say.
        assert_eq!(&page[IMG_DIGEST_OFF..MF_DIGEST_OFF], &img[..]);
        assert_eq!(&page[MF_DIGEST_OFF..SIG_OFF], &mf[..]);
        assert_eq!(&page[SIG_OFF..SIG_OFF + 64], &sig[..]);
        assert_eq!(GATE_FRAME_LEN, 32 + 32 + 64);
    }

    #[test]
    fn the_local_gate_answers_the_three_verdicts() {
        let seed = [7u8; 32];
        let (img, mf, sig) = signed(b"the program bytes", b"<app name=\"a\"/>", seed);
        let gate = LocalGate::new(key_of(seed), true);
        assert_eq!(gate.verdict(&img, &mf, &sig), Admit::Admitted);
        // A tampered image (a different digest): refused.
        let other: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(b"other bytes").into()
        };
        assert_eq!(gate.verdict(&other, &mf, &sig), Admit::Refused);
        // The wrong key: refused.
        let wrong = LocalGate::new(key_of([8u8; 32]), true);
        assert_eq!(wrong.verdict(&img, &mf, &sig), Admit::Refused);
        // The gate off: everything unsigned, nothing refused.
        let off = LocalGate::new([0u8; 32], false);
        assert_eq!(off.verdict(&other, &mf, &sig), Admit::Unsigned);
        // A malformed tail refuses, never panics.
        assert_eq!(gate.verdict(&img, &mf, &[0xFFu8; 64]), Admit::Refused);
        // The oracle seam: the local gate answers through the trait.
        let ask = GateRequest { manifest_digest: mf, sig };
        assert_eq!(GateOracle::verdict(&gate, &img, &ask), Admit::Admitted);
        assert_eq!(DEV_PUBKEY.len(), 32);
    }
}
