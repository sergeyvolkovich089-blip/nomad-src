//! The developer-mode statement (KEYS.md §3): the root's signed word
//! that a device may switch the developer mode on (or off).
//!
//! ```text
//!   0  "NMDEVMD1"
//!   8  [32] signer_id      the signing key's fingerprint
//!  40  [32] device_id      the platform key's fingerprint
//!  72  u64  on             1 on, 0 off
//!  80  u64  not_after      nanoseconds since 1601
//!  88  u64  nonce          only grows per device
//!  96  [64] signature over bytes 0..96
//! ```
//!
//! The signer is an anchor holding `KEY_ROTATE`, or a certificate that
//! chains to one and holds it too. A dev anchor never signs one: it is
//! inactive while the mode is off.

use crate::cert::{verify_ed25519, Cert};
use crate::chain::{anchor_active, verify_chain, Anchor, Context};
use crate::id::{purpose, KeyId};
use crate::TrustError;

pub const STMT_LEN: usize = 160;
const SIGNED_LEN: usize = 96;
const MAGIC: [u8; 8] = *b"NMDEVMD1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevModeStatement {
    pub signer: KeyId,
    pub device: KeyId,
    pub on: bool,
    pub not_after: u64,
    pub nonce: u64,
    pub signature: [u8; 64],
}

impl DevModeStatement {
    pub fn from_bytes(b: &[u8]) -> Result<DevModeStatement, TrustError> {
        if b.len() != STMT_LEN || b[..8] != MAGIC {
            return Err(TrustError::BadFormat);
        }
        let on = u64::from_le_bytes(b[72..80].try_into().unwrap());
        if on > 1 {
            return Err(TrustError::BadFormat);
        }
        Ok(DevModeStatement {
            signer: KeyId(b[8..40].try_into().unwrap()),
            device: KeyId(b[40..72].try_into().unwrap()),
            on: on == 1,
            not_after: u64::from_le_bytes(b[80..88].try_into().unwrap()),
            nonce: u64::from_le_bytes(b[88..96].try_into().unwrap()),
            signature: b[96..160].try_into().unwrap(),
        })
    }

    pub fn to_bytes(&self) -> [u8; STMT_LEN] {
        let mut b = [0u8; STMT_LEN];
        b[..8].copy_from_slice(&MAGIC);
        b[8..40].copy_from_slice(&self.signer.0);
        b[40..72].copy_from_slice(&self.device.0);
        b[72..80].copy_from_slice(&(self.on as u64).to_le_bytes());
        b[80..88].copy_from_slice(&self.not_after.to_le_bytes());
        b[88..96].copy_from_slice(&self.nonce.to_le_bytes());
        b[96..].copy_from_slice(&self.signature);
        b
    }

    /// A statement to sign (the tools).
    #[cfg(any(test, feature = "sign"))]
    pub fn sign(
        signer_secret: &ed25519_compact::SecretKey,
        signer: KeyId,
        device: KeyId,
        on: bool,
        not_after: u64,
        nonce: u64,
    ) -> DevModeStatement {
        let mut s = DevModeStatement { signer, device, on, not_after, nonce, signature: [0; 64] };
        let bytes = s.to_bytes();
        s.signature = *signer_secret.sign(&bytes[..SIGNED_LEN], None);
        s
    }

    /// Checks the statement for `device`, whose last accepted nonce is
    /// `last_nonce`. `signer_cert` is `None` when the signer is an
    /// anchor itself, or the signer's certificate and its chain.
    /// Returns the mode the statement asks for.
    pub fn verify(
        &self,
        ctx: &Context,
        anchors: &[Anchor],
        signer_cert: Option<(&Cert, &[Cert])>,
        device: &KeyId,
        last_nonce: u64,
    ) -> Result<bool, TrustError> {
        if self.device != *device {
            return Err(TrustError::WrongDevice);
        }
        if self.nonce <= last_nonce {
            return Err(TrustError::Replay);
        }
        if self.not_after == 0 || ctx.now > self.not_after.saturating_add(ctx.skew) {
            return Err(TrustError::Expired);
        }
        let pubkey = match signer_cert {
            None => {
                let a = anchors
                    .iter()
                    .find(|a| a.id == self.signer)
                    .filter(|a| anchor_active(ctx, a))
                    .ok_or(TrustError::NoAnchor)?;
                if a.purpose & purpose::KEY_ROTATE == 0 {
                    return Err(TrustError::PurposeDenied);
                }
                a.pubkey
            }
            Some((cert, chain)) => {
                if cert.subject_id != self.signer {
                    return Err(TrustError::BadSignature);
                }
                verify_chain(ctx, anchors, cert, chain, purpose::KEY_ROTATE)?;
                cert.pubkey
            }
        };
        let bytes = self.to_bytes();
        verify_ed25519(&pubkey, &bytes[..SIGNED_LEN], &self.signature)?;
        Ok(self.on)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::testkit::*;
    use crate::chain::NoRevocations;

    fn setup() -> (ed25519_compact::KeyPair, ed25519_compact::KeyPair, [Anchor; 1]) {
        let root = kp(1);
        let device = kp(7);
        let anchors = [root_anchor(&root, purpose::ALL & !purpose::DEV)];
        (root, device, anchors)
    }

    #[test]
    fn root_signed_statement_is_accepted() {
        let (root, device, anchors) = setup();
        let dev_id = id(&device);
        let s = DevModeStatement::sign(&root.sk, id(&root), dev_id, true, NOW + 60 * SEC, 5);
        let back = DevModeStatement::from_bytes(&s.to_bytes()).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.verify(&ctx(&NoRevocations), &anchors, None, &dev_id, 4), Ok(true));
        let off = DevModeStatement::sign(&root.sk, id(&root), dev_id, false, NOW + 60 * SEC, 6);
        assert_eq!(off.verify(&ctx(&NoRevocations), &anchors, None, &dev_id, 5), Ok(false));
    }

    #[test]
    fn another_device_is_refused() {
        let (root, device, anchors) = setup();
        let s = DevModeStatement::sign(&root.sk, id(&root), id(&device), true, NOW + 60 * SEC, 5);
        assert_eq!(
            s.verify(&ctx(&NoRevocations), &anchors, None, &id(&kp(8)), 0),
            Err(TrustError::WrongDevice)
        );
    }

    #[test]
    fn replay_and_expiry() {
        let (root, device, anchors) = setup();
        let d = id(&device);
        let s = DevModeStatement::sign(&root.sk, id(&root), d, true, NOW + 60 * SEC, 5);
        assert_eq!(s.verify(&ctx(&NoRevocations), &anchors, None, &d, 5), Err(TrustError::Replay));
        assert_eq!(s.verify(&ctx(&NoRevocations), &anchors, None, &d, 9), Err(TrustError::Replay));
        let old = DevModeStatement::sign(&root.sk, id(&root), d, true, NOW - 3600 * SEC, 6);
        assert_eq!(old.verify(&ctx(&NoRevocations), &anchors, None, &d, 0), Err(TrustError::Expired));
        let zero = DevModeStatement::sign(&root.sk, id(&root), d, true, 0, 7);
        assert_eq!(zero.verify(&ctx(&NoRevocations), &anchors, None, &d, 0), Err(TrustError::Expired));
    }

    #[test]
    fn tamper_and_wrong_signer() {
        let (root, device, anchors) = setup();
        let d = id(&device);
        let mut s = DevModeStatement::sign(&root.sk, id(&root), d, false, NOW + 60 * SEC, 5);
        s.on = true; // flipped after signing
        assert_eq!(s.verify(&ctx(&NoRevocations), &anchors, None, &d, 0), Err(TrustError::BadSignature));
        // Signed by a key that is no anchor.
        let rogue = kp(66);
        let r = DevModeStatement::sign(&rogue.sk, id(&rogue), d, true, NOW + 60 * SEC, 5);
        assert_eq!(r.verify(&ctx(&NoRevocations), &anchors, None, &d, 0), Err(TrustError::NoAnchor));
        // Right name, wrong key: the signature does not verify.
        let forged = DevModeStatement::sign(&rogue.sk, id(&root), d, true, NOW + 60 * SEC, 5);
        assert_eq!(forged.verify(&ctx(&NoRevocations), &anchors, None, &d, 0), Err(TrustError::BadSignature));
    }

    #[test]
    fn an_anchor_without_key_rotate_cannot_sign() {
        let (_, device, _) = setup();
        let weak = kp(3);
        let anchors = [root_anchor(&weak, purpose::CA | purpose::APP_SIGN)];
        let s = DevModeStatement::sign(&weak.sk, id(&weak), id(&device), true, NOW + 60 * SEC, 1);
        assert_eq!(
            s.verify(&ctx(&NoRevocations), &anchors, None, &id(&device), 0),
            Err(TrustError::PurposeDenied)
        );
    }

    #[test]
    fn a_dev_anchor_cannot_turn_the_mode_on() {
        let device = kp(7);
        let dev = kp(5);
        let anchors = [root_anchor(&dev, purpose::CA | purpose::KEY_ROTATE | purpose::DEV)];
        let s = DevModeStatement::sign(&dev.sk, id(&dev), id(&device), true, NOW + 60 * SEC, 1);
        assert_eq!(
            s.verify(&ctx(&NoRevocations), &anchors, None, &id(&device), 0),
            Err(TrustError::NoAnchor)
        );
    }

    #[test]
    fn a_ca_with_key_rotate_may_sign() {
        let (root, device, anchors) = setup();
        let ca = kp(2);
        let cert = cert(&root, &ca, purpose::CA | purpose::KEY_ROTATE, 0);
        let d = id(&device);
        let s = DevModeStatement::sign(&ca.sk, id(&ca), d, true, NOW + 60 * SEC, 1);
        assert_eq!(s.verify(&ctx(&NoRevocations), &anchors, Some((&cert, &[])), &d, 0), Ok(true));
        // A CA without the purpose may not.
        let plain = crate::chain::testkit::cert(&root, &ca, purpose::CA | purpose::APP_SIGN, 0);
        assert_eq!(
            s.verify(&ctx(&NoRevocations), &anchors, Some((&plain, &[])), &d, 0),
            Err(TrustError::PurposeDenied)
        );
    }

    #[test]
    fn form_checks() {
        let (root, device, _) = setup();
        let s = DevModeStatement::sign(&root.sk, id(&root), id(&device), true, NOW, 1);
        let mut b = s.to_bytes();
        assert!(DevModeStatement::from_bytes(&b[..159]).is_err());
        b[0] = b'X';
        assert!(DevModeStatement::from_bytes(&b).is_err());
        let mut b = s.to_bytes();
        b[72] = 2; // `on` is 0 or 1
        assert!(DevModeStatement::from_bytes(&b).is_err());
    }
}
