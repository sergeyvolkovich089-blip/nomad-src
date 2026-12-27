//! PKG_ABI — the protocol of `srv-pkg`, the package server.
//!
//! The words are generated from `proto/pkg.nidl`. By hand: the query frame
//! (a length and that many bytes, both ways) and the word of an event.

#![no_std]

mod proto;

pub use proto::ops::known as known_opcode;
pub use proto::*;

/// Frame size for query / response pages.
pub const PKG_FRAME_SIZE: usize = 4096;
pub const PKG_FRAME_HEAD: usize = 4;
pub const PKG_FRAME_MAX_PAYLOAD: usize = PKG_FRAME_SIZE - PKG_FRAME_HEAD;

/// Packs a watch event word: `event << 32 | (detail & 0xFFFF_FFFF)`.
pub const fn event_word(event: u64, detail: u64) -> u64 {
    (event << 32) | (detail & 0xFFFF_FFFF)
}

/// Encodes a length-prefixed payload into a 4096-byte page frame.
pub fn encode_query_frame(payload: &[u8], out: &mut [u8]) -> Option<usize> {
    if payload.len() > PKG_FRAME_MAX_PAYLOAD || out.len() < PKG_FRAME_HEAD + payload.len() {
        return None;
    }
    out[..4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    Some(PKG_FRAME_HEAD + payload.len())
}

/// Decodes a length-prefixed payload from a page frame.
pub fn decode_query_frame(buf: &[u8]) -> Option<&[u8]> {
    if buf.len() < PKG_FRAME_HEAD {
        return None;
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > PKG_FRAME_MAX_PAYLOAD || buf.len() < PKG_FRAME_HEAD + len {
        return None;
    }
    Some(&buf[4..4 + len])
}
