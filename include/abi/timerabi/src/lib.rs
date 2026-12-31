//! TIMER_ABI — the SRV.Timer protocol (docs/servers.md §9): one
//! userspace server per machine whose kernel owns no timer (the seL4
//! decision), built over the platform's clock source behind the
//! backend-neutral `Clock` seam — the *portability first* rule: the
//! ABI is the boundary, the backends (`hpet` on x86, `gt` on ARM)
//! are the server's private choice, published by the loader as the
//! `timer.backend` variable.
//!
//! ## Message layout (the invocation convention: 4 data + 4 cap slots)
//!
//! ```text
//! TIME_NOW: data = [op, tag, 0, 0]        caps = [-, -, -, -]
//!           reply data = [tag, status, now_ns, 0]
//! SLEEP:    data = [op, tag, deadline_ns, 0]  (absolute — the client
//!           computes `TIME_NOW + delay`)
//!           caps  = [notify_ep, -, -, -]  the client's own endpoint,
//!           minted with TIMER_EP_BRAND (cap transfer)
//!           reply data = [tag, status, 0, 0] — status 0 means
//!           *accepted*, not expired; the expiry arrives as a SEND
//! CANCEL:   data = [op, tag, sleep_tag, 0]
//!           reply data = [tag, status, 0, 0]
//! ```
//!
//! On expiry the server `SEND`s on the transferred endpoint: `r0 = 0`,
//! `r1 = the sleep's tag`, `r2 = the deadline it fired past` — one
//! notification per accepted SLEEP, correlated by tag. A client death
//! in flight leaves the record without a receiver — the SEND fails
//! (`E_IO` on the kernel word) and the record drops; the transferred
//! cap dies with the transfer, nothing leaks.
//!
//! ## The server birthright (entry slots, appended-from-the-end rule)
//!
//! | slot | grant |
//! |---|---|
//! | `arg + 0` | the server's own proc cap (self-`SYS_MAP`) |
//! | `arg + 1` | the service endpoint (discovery: `TIMER_EP_BRAND`'s
//!   twin — the server finds it by brand) |
//! | `arg + 2` | the module window (read-only — the `timer.*` facts)
//! | `arg + 3` | the clock block's frame (`GRANT_BOOT_FRAME` — the
//!   HPET register file; the ARM world grants nothing here and the
//!   backend reads the counter register instead) |
//! | `arg + 4` | the line-claim authority (`GRANT_IRQ_CONTROL`) |
//! | `arg + 5` | the server pool |
//!
//! Discovery is by kind and brand (`SYS_CAP_ENUM`), never by position;
//! the slots are the documented mint order the boot spawn path drives.

#![no_std]

mod proto;

/// The wire shapes generated from `include/proto/timer.nidl`: opcodes, statuses,
/// brands and the typed per-opcode messages ([`msg`]).
pub use proto::*;

/// The `timer.*` variable names the loader publishes (the facts the
/// server's module window carries). The namespace is reserved: a
/// config declaration there is a boot refusal.
pub const VAR_BACKEND: &str = "timer.backend";
pub const VAR_BASE: &str = "timer.base";
pub const VAR_GSI: &str = "timer.gsi";

// ---------------------------------------------------------------------------
// Request / reply
// ---------------------------------------------------------------------------

/// One decoded request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: u64,
    /// The caller's correlation id (echoed in the reply; the `SLEEP`
    /// expiry's notification word).
    pub tag: u64,
    /// `SLEEP`: the absolute deadline in nanoseconds since boot.
    /// `CANCEL`: the tag of the sleep to retire.
    pub arg: u64,
    /// `SLEEP`: the caller's notification endpoint (caps[0]).
    pub ep_cap: u64,
}

impl Request {
    /// Encodes the request into the invocation payload.
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.opcode, self.tag, self.arg, 0];
        *caps = [self.ep_cap, VOID_CAP, VOID_CAP, VOID_CAP];
    }

    /// Decodes the request from an invocation payload.
    pub fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        Self {
            opcode: data[0],
            tag: data[1],
            arg: data[2],
            ep_cap: match caps[0] {
                0 => VOID_CAP,
                cap => cap,
            },
        }
    }

    /// Whether the opcode is one this protocol defines.
    pub const fn known_opcode(&self) -> bool {
        ops::known(self.opcode)
    }

    /// The per-opcode word validation the server runs first: a
    /// `SLEEP` without the endpoint cap is refused before anything
    /// else moves.
    pub fn validate(&self) -> Result<(), u64> {
        if !self.known_opcode() {
            return Err(TIMER_E_BAD_OPCODE);
        }
        if self.opcode == TIMER_OP_SLEEP && self.ep_cap == VOID_CAP {
            return Err(TIMER_E_REFUSED);
        }
        Ok(())
    }
}

/// One reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub tag: u64,
    /// `TIMER_OK` or one of the `TIMER_E_*` codes.
    pub status: u64,
    /// `TIME_NOW`: the monotonic nanoseconds since boot. Else zero.
    pub now: u64,
}

impl Reply {
    pub const fn err(tag: u64, status: u64) -> Self {
        Self { tag, status, now: 0 }
    }

    pub const fn now_is(tag: u64, now: u64) -> Self {
        Self { tag, status: TIMER_OK, now }
    }

    pub const fn accepted(tag: u64) -> Self {
        Self { tag, status: TIMER_OK, now: 0 }
    }

    /// Decodes the reply from a return payload (the encode's mirror —
    /// `[tag, status, now, 0]`).
    pub const fn decode(data: &[u64; 4]) -> Self {
        Self {
            tag: data[0],
            status: data[1],
            now: data[2],
        }
    }

    /// Encodes the reply into the return payload.
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.tag, self.status, self.now, 0];
        *caps = [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP];
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_words_are_stable() {
        assert_eq!(TIMER_OP_TIME_NOW, 1);
        assert_eq!(TIMER_OP_SLEEP, 2);
        assert_eq!(TIMER_OP_CANCEL, 3);
        assert_eq!(TIMER_OK, 0);
        assert_eq!(TIMER_E_BAD_OPCODE, 1);
        assert_eq!(TIMER_E_BAD_TAG, 2);
        assert_eq!(TIMER_E_NO_MEMORY, 3);
        assert_eq!(TIMER_E_REFUSED, 4);
        assert_eq!(TIMER_EP_BRAND, u32::from_le_bytes(*b"tmrs") as u64);
        assert_eq!(TIMER_IRQ_BRAND, u32::from_le_bytes(*b"tmri") as u64);
        assert_eq!(TIMER_SERVICE_BRAND, u32::from_le_bytes(*b"tsrv") as u64);
    }

    #[test]
    fn requests_round_trip_the_invocation_payload() {
        let req = Request {
            opcode: TIMER_OP_SLEEP,
            tag: 0xC0FFEE,
            arg: 1_000_000,
            ep_cap: 0x42,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [TIMER_OP_SLEEP, 0xC0FFEE, 1_000_000, 0]);
        assert_eq!(caps[0], 0x42);
        assert_eq!(Request::decode(&data, &caps), req);

        // A void cap (a zero slot) decodes as absent — the SLEEP gate
        // refuses before anything moves.
        let bare = Request::decode(&[TIMER_OP_SLEEP, 1, 2, 0], &[0, 0, 0, 0]);
        assert_eq!(bare.validate(), Err(TIMER_E_REFUSED));
        assert_eq!(
            Request { opcode: 9, tag: 0, arg: 0, ep_cap: 0 }.validate(),
            Err(TIMER_E_BAD_OPCODE)
        );
        assert_eq!(
            Request { opcode: TIMER_OP_TIME_NOW, tag: 0, arg: 0, ep_cap: 0 }.validate(),
            Ok(())
        );
    }

    #[test]
    fn replies_encode_their_words() {
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        Reply::now_is(5, 0x1234).encode(&mut data, &mut caps);
        assert_eq!(data, [5, TIMER_OK, 0x1234, 0]);
        assert_eq!(caps, [VOID_CAP; 4]);
        let err = Reply::err(6, TIMER_E_BAD_TAG);
        err.encode(&mut data, &mut caps);
        assert_eq!(data[1], TIMER_E_BAD_TAG);
    }

    #[test]
    fn replies_round_trip_the_return_payload() {
        // The encode's mirror: a client reading the words back sees
        // the same reply (the srv-net wrappers' decode).
        let reply = Reply::now_is(7, 42_000_000_000);
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        reply.encode(&mut data, &mut caps);
        assert_eq!(Reply::decode(&data), reply);
        assert_eq!(Reply::decode(&data).now, 42_000_000_000);
        let err = Reply::err(9, TIMER_E_REFUSED);
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        err.encode(&mut data, &mut caps);
        assert_eq!(Reply::decode(&data), err);
    }
}
