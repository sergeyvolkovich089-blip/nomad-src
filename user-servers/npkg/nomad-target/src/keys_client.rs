//! `TrustOracle` over the `srv-keys` protocol (`mimoza-keysabi`).
//!
//! The protocol half only, behind [`KeysWire`] (see `fs_client`). Fails closed:
//! no reply, or any status but OK, is an error, never an unsigned pass.

use alloc::vec::Vec;
use core::cell::RefCell;

use keysabi::{
    KEYS_E_BAD_ALG, KEYS_E_BAD_CERT, KEYS_E_BAD_FRAME, KEYS_E_BAD_SIG, KEYS_E_DENIED, KEYS_E_EXPIRED,
    KEYS_E_NO_CLOCK, KEYS_E_NO_KEY, KEYS_E_NOT_YET, KEYS_E_REVOKED, KEYS_OK, KEYS_OP_EPOCH,
    KEYS_OP_TRUST_QUERY, KEYS_OP_VERIFY, VerifyFrame,
};
use npkg_format::{CERT_LEN, MAX_CHAIN, SIG_BYTES};
use npkg_trust::{Cert, KeyId, TrustError, TrustOracle, TrustVerdict};

/// One round trip: `[op, a, b]` → `[status, r0, r1]`; `None` when no reply came.
pub trait KeysWire {
    fn call(&mut self, op: u64, a: u64, b: u64, with_page: bool) -> Option<[u64; 3]>;
    fn page_mut(&mut self) -> &mut [u8];
}

pub struct KeysClient<W: KeysWire> {
    wire: RefCell<W>,
}

fn status_error(status: u64) -> TrustError {
    match status {
        KEYS_E_NO_KEY => TrustError::NoAnchor,
        KEYS_E_DENIED => TrustError::PurposeDenied,
        KEYS_E_BAD_CERT => TrustError::NotCa,
        KEYS_E_EXPIRED => TrustError::Expired,
        KEYS_E_NOT_YET => TrustError::NotYetValid,
        KEYS_E_REVOKED => TrustError::Revoked,
        KEYS_E_BAD_ALG => TrustError::BadAlg,
        KEYS_E_BAD_SIG => TrustError::BadSignature,
        KEYS_E_NO_CLOCK => TrustError::NoClock,
        KEYS_E_BAD_FRAME => TrustError::BadFormat,
        _ => TrustError::Transport,
    }
}

impl<W: KeysWire> KeysClient<W> {
    pub fn new(wire: W) -> Self {
        Self { wire: RefCell::new(wire) }
    }

    pub fn with_wire<T>(&self, f: impl FnOnce(&mut W) -> T) -> T {
        f(&mut self.wire.borrow_mut())
    }

    fn call(wire: &mut W, op: u64, a: u64, b: u64, with_page: bool) -> Result<(u64, u64), TrustError> {
        match wire.call(op, a, b, with_page) {
            Some([KEYS_OK, r0, r1]) => Ok((r0, r1)),
            Some([status, ..]) => Err(status_error(status)),
            None => Err(TrustError::Transport),
        }
    }
}

impl<W: KeysWire> TrustOracle for KeysClient<W> {
    fn epoch_and_devmode(&self) -> Result<(u64, bool), TrustError> {
        let (epoch, devmode) = Self::call(&mut self.wire.borrow_mut(), KEYS_OP_EPOCH, 0, 0, false)?;
        Ok((epoch, devmode != 0))
    }

    /// The clock is the server's own: `now_ns` is not sent.
    fn verify_message(
        &self,
        required_purpose: u32,
        msg: &[u8],
        sig: &[u8; SIG_BYTES],
        signer: KeyId,
        certs: &[[u8; CERT_LEN]],
        _now_ns: Option<u64>,
    ) -> Result<TrustVerdict, TrustError> {
        if certs.len() > MAX_CHAIN {
            return Err(TrustError::ChainTooDeep);
        }
        let mut frame = VerifyFrame::ZERO;
        // VERIFY signs over exactly 64 bytes; anything else would be another message.
        frame.msg = msg.try_into().map_err(|_| TrustError::BadFormat)?;
        frame.sig = *sig;
        frame.signer = signer.0;
        for (slot, cert) in frame.certs.as_chunks_mut::<CERT_LEN>().0.iter_mut().zip(certs) {
            slot.copy_from_slice(cert);
        }
        let mut chain_ids = certs
            .iter()
            .map(|raw| Cert::from_bytes(raw).map(|c| c.subject_id))
            .collect::<Result<Vec<_>, _>>()?;
        // The chain's last issuer is the anchor, as `LocalTrustOracle` reports it.
        match certs.last() {
            Some(top) => chain_ids.push(Cert::from_bytes(top)?.issuer_id),
            None => chain_ids.push(signer),
        }

        let mut wire = self.wire.borrow_mut();
        frame.encode_into(wire.page_mut()).ok_or(TrustError::BadFormat)?;
        let (epoch, word) =
            Self::call(&mut wire, KEYS_OP_VERIFY, u64::from(required_purpose), certs.len() as u64, true)?;
        Ok(TrustVerdict {
            epoch,
            allowed_purposes: word as u32,
            via_dev: word >> 32 & 1 != 0,
            signer_id: chain_ids[0],
            chain_ids,
        })
    }

    /// Always `false`: `srv-keys` answers this for no key (`TRUST_QUERY` knows
    /// anchors only and says `E_NO_KEY` for a revoked one). `VERIFY` refuses a
    /// path with a revoked key, and every caller verifies.
    fn is_revoked(&self, _key_id: KeyId) -> bool {
        false
    }

    fn query_short_key(&self, short_id: u64, required_purpose: u32) -> Result<(u64, u32), TrustError> {
        let (epoch, allowed) = Self::call(
            &mut self.wire.borrow_mut(),
            KEYS_OP_TRUST_QUERY,
            short_id,
            u64::from(required_purpose),
            false,
        )?;
        Ok((epoch, allowed as u32))
    }
}
