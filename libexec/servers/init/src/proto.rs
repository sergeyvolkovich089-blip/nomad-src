//! The `init.service` wire protocol: the operations a coordinator (and,
//! through it, the FS-integrated server-loading round) asks of the
//! root.
//!
//! A client CALLs through an endpoint capability derived under the
//! service brand; the delivered invocation carries the operation in
//! `r2` and its argument in `r3` (the four data slots `r2..r5`, of
//! which v1 uses two). The root answers through the fabricated resume
//! capability with `r2` = `0` on success and the operation's result in
//! `r3..r5`; a refusal carries one of the `INIT_E_*` codes in `r2`
//! (the root's own namespace — deliberately outside the kernel's
//! `0x100..=0x1FF` syscall range, so a client can never confuse a
//! protocol refusal with a kernel error).
//!
//! v1 operations:
//!
//! | op | request | success reply |
//! |---|---|---|
//! | `INIT_OP_SPAWN` (1) | `r3` = module index | `r3` = task id, `r4` = proc-cap slot evidence (0) |
//! | `INIT_OP_PING` (2) | — | `r3` = 0x6d69_6d6f_7a61 ("mimoza") — the liveness probe |
//! | `INIT_OP_KILL` (3) | `r3` = task id | `r3` = 0 — the child is destroyed and untracked |
//! | `INIT_OP_ENUM` (4) | `r3` = 0 (reserved) | `r3` = the spawnable module count |
//!
//! The coordinator's naming plane arrives with the FS round; the
//! opcode space is linear and append-only, like every stable table in
//! this tree.

/// Raise a server from boot module `r3` — the v1 spawn service.
pub const INIT_OP_SPAWN: u64 = 1;
/// The liveness probe: any client checks the root is serving.
pub const INIT_OP_PING: u64 = 2;
/// `KILL` (2026-11-15, the application-plane round): destroy a child
/// the root raised — `r3` = the task id. Only the root's own children
/// (the registry's); a boot-table task or a foreign id refuses
/// `INIT_E_NO_TASK` (the root never destroys what it did not raise).
pub const INIT_OP_KILL: u64 = 3;
/// `ENUM`: the spawnable world's size — `r3` = the module count (a
/// coordinator iterates `INIT_OP_SPAWN` by index until
/// `INIT_E_NO_MODULE`). The module *names* ride the loader's own
/// table, not the root's; the index is the stable coordinate.
pub const INIT_OP_ENUM: u64 = 4;

/// Protocol refusals (the root's own namespace, `0x1000..`).
pub const INIT_E_BAD_OPCODE: u64 = 0x1001;
/// The named module does not exist (no module frame under that index).
pub const INIT_E_NO_MODULE: u64 = 0x1002;
/// The module is not a spawnable image (the plan parser's refusal).
pub const INIT_E_BAD_IMAGE: u64 = 0x1003;
/// A kernel effect refused mid-spawn (the child was destroyed; the raw
/// word rides in `r3`).
pub const INIT_E_SPAWN_REFUSED: u64 = 0x1004;
/// The keeper registry is full.
pub const INIT_E_TABLE_FULL: u64 = 0x1005;
/// `KILL`/`STATUS` named a task the root did not raise (unknown id,
/// already dead, or a boot-table task outside the registry).
pub const INIT_E_NO_TASK: u64 = 0x1006;

/// The `PING` reply's `r3` word — "mimoza" as ASCII, the probe's
/// evidence that the *coordinator* answered, not some stale resume.
pub const INIT_PING_WORD: u64 = 0x6d69_6d6f_7a61;

/// One unpacked request: the operation and its first argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// The operation (`r2`).
    pub op: u64,
    /// The first argument (`r3`) — for `INIT_OP_SPAWN`, the module
    /// index.
    pub arg: u64,
}

impl Request {
    /// Unpacks a delivered invocation's data slots (`m.r` is logical
    /// `r1..r10`, so `r2` sits at index 1 and `r3` at index 2).
    pub fn unpack(data: &[u64; 4]) -> Self {
        Self {
            op: data[0],
            arg: data[1],
        }
    }
}

/// The reply's data slots (`r2..r5`), encoded for `mimoza_return`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Success: `r2 = 0`, `r3..r5` = the result words.
    Ok([u64; 3]),
    /// A refusal: `r2 = code`, `r3` = the detail word.
    Err(u64, u64),
}

impl Reply {
    /// The four data slots the composition root hands to
    /// `mimoza_return`.
    pub fn encode(&self) -> [u64; 4] {
        match self {
            Reply::Ok(words) => [0, words[0], words[1], words[2]],
            Reply::Err(code, detail) => [*code, *detail, 0, 0],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_unpacks_the_first_two_data_slots() {
        let req = Request::unpack(&[INIT_OP_SPAWN, 3, 0, 0]);
        assert_eq!(
            req,
            Request {
                op: INIT_OP_SPAWN,
                arg: 3
            }
        );
    }

    #[test]
    fn replies_encode_in_the_protocol_shape() {
        assert_eq!(
            Reply::Ok([7, 0, 0]).encode(),
            [0, 7, 0, 0],
            "success: r2 = 0, r3 = the task id"
        );
        assert_eq!(
            Reply::Err(INIT_E_NO_MODULE, 3).encode(),
            [INIT_E_NO_MODULE, 3, 0, 0],
            "refusal: r2 = the code, r3 = the detail"
        );
    }

    #[test]
    fn the_error_namespace_never_touches_the_kernel_range() {
        for code in [
            INIT_E_BAD_OPCODE,
            INIT_E_NO_MODULE,
            INIT_E_BAD_IMAGE,
            INIT_E_SPAWN_REFUSED,
            INIT_E_TABLE_FULL,
            INIT_E_NO_TASK,
        ] {
            assert!(code > 0x1FF, "code {code:#x} must sit outside 0x100..=0x1FF");
        }
    }

    #[test]
    fn ping_word_spells_mimoza() {
        let bytes = INIT_PING_WORD.to_be_bytes();
        assert_eq!(&bytes[2..], b"mimoza");
    }
}
