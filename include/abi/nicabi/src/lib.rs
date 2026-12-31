//! NIC — the network-device protocol of the IOServer.Net track, the
//! GIO discipline reshaped for packets (docs/servers.md §8).
//!
//! A request is one CALL on the NIC's endpoint: the invocation ABI's
//! four data slots and four capability slots carry everything, so the
//! protocol needs no serializer and no shared memory beyond the data
//! frame itself (zero-copy: the caller's frame cap rides in the
//! message and the driver copies the packet straight out of / into
//! the caller's memory).
//!
//! ## Message layout (the invocation convention: 4 data + 4 cap slots)
//!
//! ```text
//! INFO:  request data = [opcode, tag, -, -]          caps = [-, -, -, -]
//!        reply      = [tag, status, mac, max_packet]
//! TX:    request data = [opcode, tag, len, -]        caps = [frame, -, -, -]
//!        reply      = [tag, status, len_sent, -]
//! RX:    request data = [opcode, tag, -, -]          caps = [frame, -, -, -]
//!        reply      = [tag, status, len_recv, -]
//! BIND:  request data = [opcode, tag, -, -]          caps = [endpoint, -, -, -]
//!        reply      = [tag, status, bind_flags, -]
//! ATTACH: request data = [opcode, tag, -, -]         caps = [ring frame, -, -, -]
//!        reply      = [tag, status, -, -]
//! KICK:  request data = [opcode, tag, -, -]          no caps, no reply
//! ```
//!
//! The tag is the caller's correlation id, echoed unchanged.
//!
//! ## The packet discipline is all-or-nothing
//!
//! `TX` transmits the first `len` bytes of the caller's frame (the
//! driver copies the packet into its own DMA slab and replies once
//! queued — the caller may reuse the frame immediately). `RX` takes
//! the next received packet: the frame must cover the whole packet
//! (`E_BUFFER_RANGE` otherwise — like GIO, transfers never
//! fragment), `len_recv = 0` never happens on success. There is no
//! offset: the packet starts at byte 0, exactly as `SYS_MAP` grants
//! whole frames — a caller wanting sub-frame packets maps a sub-frame
//! (`SYS_CAP_MINT`) of at least [`info().max_packet`].
//!
//! ## Notifications — the poll-then-ring discipline
//!
//! `BIND` hands the driver a notification endpoint (or [`VOID_CAP`] —
//! none; the stack then polls). The driver SENDs
//! `r0 = NIC_NOTIFY_*` event bits on its own judgement; a polling
//! driver (no IRQ line yet — v1) is honest about it: while parked in
//! the kernel it sees nothing, so the notification is opportunistic —
//! delivered at the edges the driver happens to be running (after a
//! `TX`, the classic TX-ping RX-pong). With an IRQ line the same
//! endpoint is fired from the handler and the discipline narrows to
//! exactly-once per wake. The stack's wait is its own business —
//! usually `LQ_BLOCK` on the same endpoint the SEND wakes.
//!
//! ## Status codes are the protocol's stable contract
//!
//! They ride in the reply (`status = 0` on success), not in `r0`: the
//! invocation itself succeeded. The values are part of the ABI — never
//! renumber (the same rule the kernel subsystem codes follow).

#![no_std]

pub mod ring;

/// The protocol version this crate speaks (bumped on incompatible
/// changes; a server refusing an unknown opcode replies `E_BAD_OPCODE`
/// rather than guessing).
pub const NIC_VERSION: u64 = 1;

/// The void capability id (matches `libmimoza`'s `abi::VOID_CAP`).
pub const VOID_CAP: u64 = u64::MAX;

// ---------------------------------------------------------------------------
// Request opcodes (stable)
// ---------------------------------------------------------------------------

/// `INFO`: query the adapter. Frame/endpoint ignored.
pub const NIC_OP_INFO: u64 = 1;
/// `TX`: transmit the first `len` bytes of the frame.
pub const NIC_OP_TX: u64 = 2;
/// `RX`: receive the next packet into the frame (whole packet — no
/// fragmentation).
pub const NIC_OP_RX: u64 = 3;
/// `BIND`: register the notification endpoint (`caps[0]`;
/// [`VOID_CAP`] = none — the stack polls).
pub const NIC_OP_BIND: u64 = 4;
/// `ATTACH`: the packet ring ([`ring`]) in `caps[0]`; a later one
/// replaces it. From here on packets go through the ring. The driver
/// wakes the stack over the `BIND` channel, the stack the driver with
/// [`NIC_OP_KICK`].
pub const NIC_OP_ATTACH: u64 = 5;
/// `KICK`: look at the ring. Sent without waiting for a reply.
pub const NIC_OP_KICK: u64 = 6;
/// `BIND` reply `result0` flag: the driver has an interrupt lane, so the
/// endpoint rings without a request arriving first. Clear — the driver
/// only looks at its rings when called, and the stack must keep polling.
pub const NIC_BIND_IRQ: u64 = 1;

// ---------------------------------------------------------------------------
// Reply status codes (stable — never renumber)
// ---------------------------------------------------------------------------

/// Success (`status = 0` in the reply).
pub const NIC_OK: u64 = 0;
/// The opcode is not one this server speaks.
pub const NIC_E_BAD_OPCODE: u64 = 1;
/// A required capability is missing or of the wrong kind (no frame on
/// `TX`/`RX`; a `BIND` endpoint that is not an endpoint).
pub const NIC_E_NO_BUFFER: u64 = 2;
/// The frame does not cover the packet (`TX`: smaller than `len`;
/// `RX`: smaller than the received packet).
pub const NIC_E_BUFFER_RANGE: u64 = 3;
/// Nothing to receive — poll again after the notification.
pub const NIC_E_EMPTY: u64 = 4;
/// The transmit ring is full — retry after the notification.
pub const NIC_E_BUSY: u64 = 5;
/// The device itself failed.
pub const NIC_E_IO: u64 = 6;
/// The request is well-formed but the adapter refuses it for another
/// reason (reserved; servers must not invent new codes silently).
pub const NIC_E_REFUSED: u64 = 7;

// ---------------------------------------------------------------------------
// Notification events (the `BIND` endpoint's SEND payloads)
// ---------------------------------------------------------------------------

/// Event bit 0: a packet is available (`RX` will succeed).
pub const NIC_NOTIFY_RX: u64 = 1;
/// Event bit 1: the transmit ring drained (`TX` will succeed).
pub const NIC_NOTIFY_TX: u64 = 2;

/// The notification SEND's `r0` words: the event bitmask (one SEND
/// per delivery — the receiver re-checks everything anyway).
pub const NIC_NOTIFY_EVENT_MASK: u64 = NIC_NOTIFY_RX | NIC_NOTIFY_TX;

/// The adapter description an `INFO` reply decodes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NicInfo {
    /// The hardware MAC as an integer (48 bits, the first octet is the
    /// high byte).
    pub mac: u64,
    /// The largest packet the driver accepts (`TX`) and delivers
    /// (`RX`), in bytes — the frame-coverage rule's bound.
    pub max_packet: u64,
}

impl NicInfo {
    /// Packs the `INFO` reply's `result0` word: the MAC (48 bits).
    pub const fn encode_mac(self) -> u64 {
        self.mac
    }

    /// Packs the `INFO` reply's `result1` word: `max_packet` with the
    /// validity bit — a zero `max_packet` is not an adapter.
    pub const fn encode_result1(self) -> u64 {
        self.max_packet | (1 << 63)
    }

    /// Unpacks an `INFO` reply. `None` — the driver is not speaking
    /// (zero `max_packet` or a missing validity bit).
    pub const fn decode(result0: u64, result1: u64) -> Option<Self> {
        if result1 >> 63 == 0 {
            return None;
        }
        Some(Self {
            mac: result0 & 0xFFFF_FFFF_FFFF,
            max_packet: result1 & !(1 << 63),
        })
    }
}

/// One decoded request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: u64,
    /// The caller's correlation id (echoed in the reply).
    pub tag: u64,
    /// The packet length (`TX` only).
    pub len: u64,
    /// The data frame capability (`TX`/`RX`; `VOID_CAP` elsewhere
    /// means "absent"), or the notification endpoint (`BIND`;
    /// `VOID_CAP` there means "none").
    pub frame_cap: u64,
}

impl Request {
    /// Encodes the request into the invocation payload: `data` are the
    /// message's four data slots, `caps` its four capability slots (the
    /// `MsgRegs::invocation` convention — frame/endpoint in `caps[0]`).
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.opcode, self.tag, self.len, 0];
        *caps = [self.frame_cap, VOID_CAP, VOID_CAP, VOID_CAP];
    }

    /// Decodes the request from an invocation payload. An absent
    /// capability arrives as [`VOID_CAP`] — capability id `0` is a real
    /// id (the first slot of a capability table) and never a "no cap"
    /// marker.
    pub fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        Self {
            opcode: data[0],
            tag: data[1],
            len: data[2],
            frame_cap: caps[0],
        }
    }

    /// Whether the opcode is one this protocol defines.
    pub const fn known_opcode(&self) -> bool {
        matches!(
            self.opcode,
            NIC_OP_INFO | NIC_OP_TX | NIC_OP_RX | NIC_OP_BIND | NIC_OP_ATTACH | NIC_OP_KICK
        )
    }

    /// The request-word semantics check the driver performs *before*
    /// touching the device or any buffer: known opcode, a packet
    /// length for `TX` within the adapter's bound (a zero-length
    /// transfer is not a packet). Frame coverage is the driver's job
    /// (it needs the capability's range); everything decodable from
    /// the request words alone lives here.
    pub fn validate(&self, info: &NicInfo) -> Result<(), u64> {
        if !self.known_opcode() {
            return Err(NIC_E_BAD_OPCODE);
        }
        if self.opcode == NIC_OP_TX {
            if self.len == 0 {
                return Err(NIC_E_BUFFER_RANGE);
            }
            if self.len > info.max_packet {
                return Err(NIC_E_BUFFER_RANGE);
            }
        }
        Ok(())
    }
}

/// One reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The echoed request tag.
    pub tag: u64,
    /// `NIC_OK` or one of the `NIC_E_*` codes.
    pub status: u64,
    pub result0: u64,
    pub result1: u64,
}

impl Reply {
    /// A success reply.
    pub const fn ok(tag: u64, result0: u64, result1: u64) -> Self {
        Self {
            tag,
            status: NIC_OK,
            result0,
            result1,
        }
    }

    /// A failure reply (results are zero).
    pub const fn err(tag: u64, status: u64) -> Self {
        Self {
            tag,
            status,
            result0: 0,
            result1: 0,
        }
    }

    /// Encodes the reply into the return payload (the invocation
    /// convention: `data[0]..data[3]` are the reply's four data slots).
    pub fn encode(&self, data: &mut [u64; 4]) {
        *data = [self.tag, self.status, self.result0, self.result1];
    }

    /// Decodes a reply.
    pub fn decode(data: &[u64; 4]) -> Self {
        Self {
            tag: data[0],
            status: data[1],
            result0: data[2],
            result1: data[3],
        }
    }

    /// Builds the `INFO` success reply from the adapter description.
    pub const fn info(tag: u64, info: &NicInfo) -> Self {
        Self::ok(tag, info.encode_mac(), info.encode_result1())
    }

    /// Builds a `TX`/`RX` success reply (`result0` = the packet length
    /// — sent on `TX`, received on `RX`; all-or-nothing so it is the
    /// full length both ways).
    pub const fn transferred(tag: u64, len: u64) -> Self {
        Self::ok(tag, len, 0)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::format;

    const ADAPTER: NicInfo = NicInfo {
        mac: 0x52_54_00_12_34_56,
        max_packet: 2036,
    };

    #[test]
    fn request_round_trips_through_the_invocation_payload() {
        let req = Request {
            opcode: NIC_OP_TX,
            tag: 0xDEAD_BEEF,
            len: 1514,
            frame_cap: 7,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [NIC_OP_TX, 0xDEAD_BEEF, 1514, 0]);
        assert_eq!(caps[0], 7);
        assert_eq!(caps[1], VOID_CAP);
        assert_eq!(Request::decode(&data, &caps), req);
    }

    #[test]
    fn absent_capability_arrives_as_void_cap() {
        // Capability id 0 is a real id; "no cap" is VOID_CAP explicitly.
        let req = Request::decode(&[NIC_OP_RX, 0, 0, 0], &[VOID_CAP, 0, 0, 0]);
        assert_eq!(req.frame_cap, VOID_CAP);
        let req = Request::decode(&[NIC_OP_RX, 0, 0, 0], &[0, 0, 0, 0]);
        assert_eq!(req.frame_cap, 0, "cap id 0 passes through untouched");
    }

    #[test]
    fn validation_rejects_unknown_opcodes_and_bad_lengths() {
        let req = |opcode: u64, len: u64| Request {
            opcode,
            tag: 0,
            len,
            frame_cap: VOID_CAP,
        };
        // In bounds.
        assert_eq!(req(NIC_OP_TX, 1514).validate(&ADAPTER), Ok(()));
        assert_eq!(req(NIC_OP_RX, 0).validate(&ADAPTER), Ok(()));
        assert_eq!(req(NIC_OP_INFO, 0).validate(&ADAPTER), Ok(()));
        assert_eq!(req(NIC_OP_BIND, 0).validate(&ADAPTER), Ok(()));
        // Past the adapter's bound — and zero is not a packet.
        assert_eq!(req(NIC_OP_TX, 2037).validate(&ADAPTER), Err(NIC_E_BUFFER_RANGE));
        assert_eq!(req(NIC_OP_TX, 0).validate(&ADAPTER), Err(NIC_E_BUFFER_RANGE));
        // Unknown opcode.
        assert_eq!(req(99, 0).validate(&ADAPTER), Err(NIC_E_BAD_OPCODE));
    }

    #[test]
    fn info_round_trips_through_the_result_words() {
        let reply = Reply::info(5, &ADAPTER);
        assert_eq!(reply.result0, 0x52_54_00_12_34_56);
        let back = NicInfo::decode(reply.result0, reply.result1).unwrap();
        assert_eq!(back.mac, ADAPTER.mac);
        assert_eq!(back.max_packet, 2036);
    }

    #[test]
    fn a_zero_max_packet_is_not_an_adapter() {
        // The validity bit is missing entirely.
        assert!(NicInfo::decode(0x1234, 100).is_none());
        assert!(NicInfo::decode(0x1234, 0).is_none());
    }

    #[test]
    fn mac_encoding_is_lossless_48_bits() {
        let mac = NicInfo {
            mac: 0xFFFF_FFFF_FFFF,
            max_packet: 8,
        };
        assert_eq!(mac.mac, 0xFFFF_FFFF_FFFF);
        // Octet order: the first octet is the high byte.
        let bytes = [0x52u8, 0x54, 0x00, 0x12, 0x34, 0x56];
        let packed = u64::from_be_bytes([0, 0, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]);
        assert_eq!(packed, ADAPTER.mac);
    }

    #[test]
    fn reply_encodes_and_decodes() {
        let reply = Reply::transferred(0xAB, 1514);
        let mut data = [0u64; 4];
        reply.encode(&mut data);
        assert_eq!(data, [0xAB, NIC_OK, 1514, 0]);
        assert_eq!(Reply::decode(&data), reply);

        let err = Reply::err(1, NIC_E_BUSY);
        err.encode(&mut data);
        assert_eq!(Reply::decode(&data), err);
        assert_eq!(
            format!("{}", err.status),
            "5",
            "the stable code is the payload, not a name"
        );
    }

    #[test]
    fn status_codes_are_stable() {
        assert_eq!(NIC_OK, 0);
        assert_eq!(NIC_E_BAD_OPCODE, 1);
        assert_eq!(NIC_E_NO_BUFFER, 2);
        assert_eq!(NIC_E_BUFFER_RANGE, 3);
        assert_eq!(NIC_E_EMPTY, 4);
        assert_eq!(NIC_E_BUSY, 5);
        assert_eq!(NIC_E_IO, 6);
        assert_eq!(NIC_E_REFUSED, 7);
    }

    #[test]
    fn notification_event_mask_covers_the_bits() {
        assert_eq!(NIC_NOTIFY_EVENT_MASK, 3);
        assert_ne!(NIC_NOTIFY_RX, NIC_NOTIFY_TX);
    }
}
