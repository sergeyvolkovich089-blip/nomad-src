//! NETPLUG — the pipeline-plugin contract of the network stack
//! (docs/servers.md §8, the firewall tranche's ABI).
//!
//! A plugin is a separate capability task the stack calls at the
//! pipeline's hook points: one CALL per packet under inspection, the
//! frame riding as a read-only capability (the plugin *maps* it —
//! nothing hands the plugin write authority over the stack's
//! memory), the verdict riding back in the reply's words.
//!
//! ```text
//! request:  data = [opcode, tag, hook, frame_len]   caps = [frame, -, -, -]
//! reply:    data = [tag, verdict, 0, 0]
//! ```
//!
//! ## The verdict discipline is fail-closed
//!
//! `ACCEPT` and `DROP` are the whole surface (mutation — a rewritten
//! frame — is future work: `REWRITE` with `new_len` would need
//! write authority, a different grant). Everything else — an unknown
//! verdict, no reply, a dead plugin, a timeout — the stack reads as
//! `DROP`. A firewall that fails open is not a firewall.
//!
//! ## Hook points (the netfilter order)
//!
//! * `RX` — the frame came off the wire, before the IP stack saw it.
//! * `TX` — the frame is about to the wire, after the stack built it.
//!
//! The hook order within one point is registration order — the
//! config channel's plugin table, the first subscriber sees the
//! packet first; the first `DROP` wins.

#![no_std]

/// The protocol version this crate speaks.
pub const NETPLUG_VERSION: u64 = 1;

/// The void capability id (matches `libmimoza`'s `abi::VOID_CAP`).
pub const VOID_CAP: u64 = u64::MAX;

// ---------------------------------------------------------------------------
// Request opcodes (stable)
// ---------------------------------------------------------------------------

/// `HOOK`: the frame is under inspection. The hook point rides in
/// `data[2]` (the stack's single plugin surface — one opcode, the
/// hook names where).
pub const NETPLUG_OP_HOOK: u64 = 1;

/// Hook point 0: received (before the stack).
pub const HOOK_RX: u64 = 0;
/// Hook point 1: about to transmit (after the stack).
pub const HOOK_TX: u64 = 1;

/// The hook word's valid mask (unknown hook points refuse — the
/// plugin cannot be asked about a pipeline position it doesn't know).
pub const HOOK_VALID: u64 = HOOK_RX | HOOK_TX;

// ---------------------------------------------------------------------------
// Verdicts (stable — never renumber)
// ---------------------------------------------------------------------------

/// The frame continues down the pipeline.
pub const VERDICT_ACCEPT: u64 = 0;
/// The frame stops here (the sender sees nothing — a silent drop).
pub const VERDICT_DROP: u64 = 1;
/// Anything the stack cannot read as ACCEPT or DROP — the
/// fail-closed reading.
pub const VERDICT_UNKNOWN: u64 = u64::MAX;

/// One decoded hook request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: u64,
    /// The stack's correlation id (echoed in the reply).
    pub tag: u64,
    /// The hook point ([`HOOK_RX`] or [`HOOK_TX`]).
    pub hook: u64,
    /// The frame's live byte length (the plugin's inspection bound).
    pub frame_len: u64,
    /// The frame capability — read-only by the stack's grant.
    pub frame_cap: u64,
}

impl Request {
    /// Encodes the request into the invocation payload.
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.opcode, self.tag, self.hook, self.frame_len];
        *caps = [self.frame_cap, VOID_CAP, VOID_CAP, VOID_CAP];
    }

    /// Decodes the request from an invocation payload.
    pub fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        Self {
            opcode: data[0],
            tag: data[1],
            hook: data[2],
            frame_len: data[3],
            frame_cap: caps[0],
        }
    }

    /// Whether the hook point is one the protocol defines.
    pub const fn known_hook(&self) -> bool {
        matches!(self.opcode, NETPLUG_OP_HOOK) && self.hook & HOOK_VALID == self.hook
    }
}

/// The stack's reading of a plugin reply — the fail-closed fold.
pub const fn verdict_of(reply_word: u64) -> u64 {
    match reply_word {
        VERDICT_ACCEPT => VERDICT_ACCEPT,
        VERDICT_DROP => VERDICT_DROP,
        _ => VERDICT_UNKNOWN,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn request_round_trips_through_the_invocation_payload() {
        let req = Request {
            opcode: NETPLUG_OP_HOOK,
            tag: 7,
            hook: HOOK_TX,
            frame_len: 1514,
            frame_cap: 9,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [NETPLUG_OP_HOOK, 7, HOOK_TX, 1514]);
        assert_eq!(caps, [9, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(Request::decode(&data, &caps), req);
    }

    #[test]
    fn hook_points_are_known_or_refused() {
        let rx = Request {
            opcode: NETPLUG_OP_HOOK,
            tag: 0,
            hook: HOOK_RX,
            frame_len: 0,
            frame_cap: VOID_CAP,
        };
        assert!(rx.known_hook());
        let bogus = Request {
            hook: 5,
            ..rx
        };
        assert!(!bogus.known_hook(), "an unknown hook point refuses");
        let wrong_op = Request {
            opcode: 9,
            ..rx
        };
        assert!(!wrong_op.known_hook(), "an unknown opcode refuses");
    }

    #[test]
    fn the_verdict_fold_is_fail_closed() {
        assert_eq!(verdict_of(VERDICT_ACCEPT), VERDICT_ACCEPT);
        assert_eq!(verdict_of(VERDICT_DROP), VERDICT_DROP);
        // Everything else — garbage, zero-bits — reads as UNKNOWN.
        assert_eq!(verdict_of(42), VERDICT_UNKNOWN);
        assert_eq!(verdict_of(u64::MAX), VERDICT_UNKNOWN);
    }

    #[test]
    fn verdict_values_are_stable() {
        assert_eq!(VERDICT_ACCEPT, 0);
        assert_eq!(VERDICT_DROP, 1);
        assert_eq!(HOOK_RX, 0);
        assert_eq!(HOOK_TX, 1);
    }
}
