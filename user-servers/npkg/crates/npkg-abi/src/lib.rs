//! Wire ABI for `srv-pkg` matching `proto/pkg.nidl` (`no_std`, zero dependencies).

#![no_std]

pub const PKG_VERSION: u64 = 1;
pub const VOID_CAP: u64 = u64::MAX;

/// Door service brand: `tag("pkgs")` little-endian.
pub const PKG_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"pkgs") as u64;
/// Admin badge bit granting mutating transactions, rollback, and GC.
pub const PKG_BADGE_ADMIN: u64 = 1 << 63;
/// Launch badge bit granting `PREPARE_RUN`.
pub const PKG_BADGE_LAUNCH: u64 = 1 << 62;

/// `TXN_BEGIN` flags.
pub const PKG_TXN_FLAG_TEST: u64 = 1;
pub const PKG_TXN_FLAG_ALLOW_DEV: u64 = 2;
pub const PKG_TXN_FLAG_NO_COMPAT_MF: u64 = 4;

/// `WATCH` event codes (delivered as `event << 32 | detail`).
pub const PKG_EVENT_INSTALLED: u64 = 1;
pub const PKG_EVENT_REMOVED: u64 = 2;
pub const PKG_EVENT_ROLLED_BACK: u64 = 3;
pub const PKG_EVENT_GC: u64 = 4;
pub const PKG_EVENT_REVOKED: u64 = 5;

/// Protocol status codes.
pub const PKG_OK: u64 = 0;
pub const PKG_E_BAD_OPCODE: u64 = 1;
pub const PKG_E_DENIED: u64 = 32;
pub const PKG_E_NOT_FOUND: u64 = 33;
pub const PKG_E_BAD_ARCHIVE: u64 = 34;
pub const PKG_E_BAD_SIG: u64 = 35;
pub const PKG_E_REVOKED: u64 = 36;
pub const PKG_E_MISSING_DEP: u64 = 37;
pub const PKG_E_FORBIDDEN_PATH: u64 = 38;
pub const PKG_E_TXN_BUSY: u64 = 39;
pub const PKG_E_NO_TXN: u64 = 40;
pub const PKG_E_BAD_FRAME: u64 = 41;
pub const PKG_E_FULL: u64 = 42;
pub const PKG_E_IO: u64 = 43;
pub const PKG_E_DEV_REQUIRED: u64 = 44;
pub const PKG_E_CONFLICT: u64 = 45;

/// Opcodes.
pub const PKG_OP_LIST: u64 = 1;
pub const PKG_OP_INFO: u64 = 2;
pub const PKG_OP_FILES: u64 = 3;
pub const PKG_OP_OWNER: u64 = 4;
pub const PKG_OP_PROVIDES: u64 = 5;
pub const PKG_OP_REQUIRES: u64 = 6;
pub const PKG_OP_WHATREQUIRES: u64 = 7;
pub const PKG_OP_RECEIPT: u64 = 8;
pub const PKG_OP_VERIFY: u64 = 9;
pub const PKG_OP_AUDIT: u64 = 10;
pub const PKG_OP_GENERATIONS: u64 = 11;
pub const PKG_OP_INSPECT_HANDLE: u64 = 12;
pub const PKG_OP_WATCH: u64 = 13;

pub const PKG_OP_PREPARE_RUN: u64 = 20;

pub const PKG_OP_TXN_BEGIN: u64 = 32;
pub const PKG_OP_TXN_ADD_HANDLE: u64 = 33;
pub const PKG_OP_TXN_REMOVE: u64 = 34;
pub const PKG_OP_TXN_COMMIT: u64 = 35;
pub const PKG_OP_TXN_ABORT: u64 = 36;
pub const PKG_OP_ROLLBACK: u64 = 37;
pub const PKG_OP_GC: u64 = 38;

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

pub const fn known_opcode(op: u64) -> bool {
    matches!(
        op,
        PKG_OP_LIST
            | PKG_OP_INFO
            | PKG_OP_FILES
            | PKG_OP_OWNER
            | PKG_OP_PROVIDES
            | PKG_OP_REQUIRES
            | PKG_OP_WHATREQUIRES
            | PKG_OP_RECEIPT
            | PKG_OP_VERIFY
            | PKG_OP_AUDIT
            | PKG_OP_GENERATIONS
            | PKG_OP_INSPECT_HANDLE
            | PKG_OP_WATCH
            | PKG_OP_PREPARE_RUN
            | PKG_OP_TXN_BEGIN
            | PKG_OP_TXN_ADD_HANDLE
            | PKG_OP_TXN_REMOVE
            | PKG_OP_TXN_COMMIT
            | PKG_OP_TXN_ABORT
            | PKG_OP_ROLLBACK
            | PKG_OP_GC
    )
}
