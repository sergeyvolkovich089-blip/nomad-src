//! GIO — the block-I/O protocol of IOServer.Disk, the UDI GIO metalanguage
//! reshaped for the register fast path.
//!
//! A request is one CALL on the volume's endpoint: the invocation ABI's
//! four data slots and four capability slots carry everything, so the
//! protocol needs no serializer, no descriptor ring and no shared memory
//! beyond the data frame itself (zero-copy: the caller's frame cap rides
//! in the message and the device DMAs straight into the caller's memory).
//!
//! ## Message layout (the invocation convention: 4 data + 4 cap slots)
//!
//! ```text
//! request:  data = [opcode, tag, lba, count]   caps = [frame, -, -, -]
//! reply:    data = [tag, status, result0, result1]
//! ```
//!
//! The tag is the caller's correlation id, echoed unchanged — a caller
//! with several requests in flight tells the answers apart (the protocol
//! is designed for a future pipelined ring mode; the synchronous CALL
//! path answers in order and may leave the tag at zero).
//!
//! `result0`/`result1` are opcode-specific and meaningful only on
//! success: `INFO` returns `result0 = lba_count` (capacity in blocks) and
//! `result1 = block_size | (MEDIA_RO << 0)`; `READ`/`WRITE`/`WRITE_FUA`
//! return `result0 = blocks transferred` (always the full count —
//! transfers are all-or-nothing) and `result1 = 0`; `FLUSH` returns
//! zeros.
//!
//! ## The frame is the buffer — and the write path is hardened by it
//!
//! `READ` points the device at the caller's frame (the device *writes*
//! it, so a read-only frame is refused: `E_NO_BUFFER` — read-only
//! authority cannot convey a DMA write). `WRITE` accepts a read-only
//! frame gladly and maps it read-only into the device's space: the device
//! physically cannot scribble the client's memory. The frame must cover
//! `count * block_size` bytes (`E_BUFFER_RANGE` otherwise) — the server
//! checks coverage against the frame capability exactly like `SYS_DMA_MAP`
//! does, one authority rule all the way down. `WRITE_FUA` is `WRITE` with
//! a media barrier: the server may cache a plain write, but a `WRITE_FUA`
//! block is on non-volatile media by the time the reply arrives (the
//! ordered journal's commit-block guarantee).
//!
//! ## Status codes are the protocol's stable contract
//!
//! They ride in the reply (`status = 0` on success), not in `r0`: the
//! invocation itself succeeded. The values are part of the ABI — never
//! renumber (the same rule the kernel subsystem codes follow).

#![no_std]

/// The protocol version this crate speaks (bumped on incompatible
/// changes; a server refusing an unknown opcode replies `E_BAD_OPCODE`
/// rather than guessing).
pub const GIO_VERSION: u64 = 1;

/// The void capability id (matches `libmimoza`'s `abi::VOID_CAP`).
pub const VOID_CAP: u64 = u64::MAX;

/// The connect-grant brand the loader stamps on a client's endpoint to
/// IOServer.Disk — the config's `connect.brand` word (`"gio"`, the same
/// four-byte LE discipline timerabi's `tsrv` answers by): the client
/// finds its disk authority by this word in the cap scan
/// (`a0 == GIO_SERVICE_BRAND`), the way srv-fs finds its timer.
pub const GIO_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"gio\0") as u64;

// ---------------------------------------------------------------------------
// Request opcodes (stable)
// ---------------------------------------------------------------------------

/// `INFO`: query the volume. `lba`/`count`/frame ignored.
pub const GIO_OP_INFO: u64 = 1;
/// `READ`: `count` blocks from `lba` into the frame (the device writes
/// the frame — read-only frames are refused).
pub const GIO_OP_READ: u64 = 2;
/// `WRITE`: `count` blocks from the frame to `lba` (a read-only frame is
/// mapped read-only DMA — the hardened path).
pub const GIO_OP_WRITE: u64 = 3;
/// `FLUSH`: force volatile media caches; `lba`/`count`/frame ignored.
pub const GIO_OP_FLUSH: u64 = 4;
/// `WRITE_FUA`: `count` blocks from the frame to `lba` with the FUA
/// guarantee — the transfer reaches non-volatile media before the reply
/// (a write-through plus barrier on a caching server, a single flagged
/// command on an FUA-capable device). The one opcode a write-back cache
/// must bypass its dirty tier for: an ordered journal commits by writing
/// its data, flushing, then landing the commit block with this opcode.
pub const GIO_OP_WRITE_FUA: u64 = 5;

// ---------------------------------------------------------------------------
// Reply status codes (stable — never renumber)
// ---------------------------------------------------------------------------

/// Success (`status = 0` in the reply).
pub const GIO_OK: u64 = 0;
/// The opcode is not one this server speaks.
pub const GIO_E_BAD_OPCODE: u64 = 1;
/// `lba + count` leaves the volume (`E_BOUNDS`).
pub const GIO_E_BOUNDS: u64 = 2;
/// No frame capability, or one of the wrong kind (note: a *read-only*
/// frame on `READ` lands here too — it cannot convey a device write).
pub const GIO_E_NO_BUFFER: u64 = 3;
/// The frame does not cover `count * block_size` bytes.
pub const GIO_E_BUFFER_RANGE: u64 = 4;
/// The medium is read-only and the request was a `WRITE`.
pub const GIO_E_MEDIA_RO: u64 = 5;
/// The device itself failed; the transfer did not happen (all-or-nothing).
pub const GIO_E_IO: u64 = 6;
/// The request is well-formed but the volume refuses it for another
/// reason (reserved; servers must not invent new codes silently).
pub const GIO_E_REFUSED: u64 = 7;

/// `INFO` reply, `result1` bit 0: the medium is read-only (writes fail
/// with `E_MEDIA_RO` without touching the device).
pub const GIO_INFO_MEDIA_RO: u64 = 1;

/// The volume description an `INFO` reply decodes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Capacity in blocks of `block_size` bytes.
    pub lba_count: u64,
    /// The block size in bytes (the LBA unit); never zero.
    pub block_size: u64,
    /// Whether the medium refuses writes.
    pub media_ro: bool,
}

impl DeviceInfo {
    /// Packs the `INFO` reply's `result1` word: `block_size |
    /// (MEDIA_RO << 0)`.
    pub const fn encode_result1(self) -> u64 {
        self.block_size | if self.media_ro { GIO_INFO_MEDIA_RO } else { 0 }
    }

    /// Unpacks an `INFO` reply's `result1` word. `None` — a block size of
    /// zero (a volume without blocks is not a volume).
    pub const fn decode_result1(result1: u64) -> Option<Self> {
        if result1 & !GIO_INFO_MEDIA_RO == 0 {
            return None;
        }
        Some(Self {
            lba_count: 0,
            block_size: result1 & !GIO_INFO_MEDIA_RO,
            media_ro: result1 & GIO_INFO_MEDIA_RO != 0,
        })
    }

    /// The byte length of a `count`-block transfer, or `None` on
    /// overflow — the checked heart of the frame-coverage rule.
    pub const fn transfer_bytes(&self, count: u64) -> Option<u64> {
        count.checked_mul(self.block_size)
    }
}

/// One decoded request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: u64,
    /// The caller's correlation id (echoed in the reply).
    pub tag: u64,
    /// The first block (`READ`/`WRITE`).
    pub lba: u64,
    /// The block count (`READ`/`WRITE`; zero elsewhere).
    pub count: u64,
    /// The buffer frame capability (`READ`/`WRITE`; `VOID_CAP` elsewhere
    /// means "absent").
    pub frame_cap: u64,
}

impl Request {
    /// Encodes the request into the invocation payload: `data` are the
    /// message's four data slots, `caps` its four capability slots (the
    /// `MsgRegs::invocation` convention — frame in `caps[0]`).
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.opcode, self.tag, self.lba, self.count];
        *caps = [self.frame_cap, VOID_CAP, VOID_CAP, VOID_CAP];
    }

    /// Decodes the request from an invocation payload. An absent frame
    /// arrives as [`VOID_CAP`] — capability id `0` is a real id (the
    /// first slot of a capability table) and never a "no cap" marker.
    pub fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        Self {
            opcode: data[0],
            tag: data[1],
            lba: data[2],
            count: data[3],
            frame_cap: caps[0],
        }
    }

    /// Whether the opcode is one this protocol defines.
    pub const fn known_opcode(&self) -> bool {
        matches!(
            self.opcode,
            GIO_OP_INFO | GIO_OP_READ | GIO_OP_WRITE | GIO_OP_FLUSH | GIO_OP_WRITE_FUA
        )
    }

    /// The request-word semantics check the server performs *before*
    /// touching the device or any buffer: known opcode, transfer within
    /// the volume, media writable for `WRITE`/`WRITE_FUA`. Frame coverage
    /// is the server's job (it needs the capability's range); everything
    /// decidable from the request words alone lives here.
    pub fn validate(&self, info: &DeviceInfo) -> Result<(), u64> {
        if !self.known_opcode() {
            return Err(GIO_E_BAD_OPCODE);
        }
        match self.opcode {
            GIO_OP_READ | GIO_OP_WRITE | GIO_OP_WRITE_FUA => {
                if self.count == 0 {
                    return Err(GIO_E_BOUNDS);
                }
                let end = self.lba.checked_add(self.count).ok_or(GIO_E_BOUNDS)?;
                if end > info.lba_count {
                    return Err(GIO_E_BOUNDS);
                }
                if self.opcode != GIO_OP_READ && info.media_ro {
                    return Err(GIO_E_MEDIA_RO);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// One reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The echoed request tag.
    pub tag: u64,
    /// `GIO_OK` or one of the `GIO_E_*` codes.
    pub status: u64,
    pub result0: u64,
    pub result1: u64,
}

impl Reply {
    /// A success reply.
    pub const fn ok(tag: u64, result0: u64, result1: u64) -> Self {
        Self {
            tag,
            status: GIO_OK,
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

    /// Builds the `INFO` success reply from the volume description.
    pub const fn info(tag: u64, info: &DeviceInfo) -> Self {
        Self::ok(tag, info.lba_count, info.encode_result1())
    }

    /// Builds a `READ`/`WRITE` success reply (full transfer, all-or-nothing).
    pub const fn transferred(tag: u64, count: u64) -> Self {
        Self::ok(tag, count, 0)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::format;

    const DISK: DeviceInfo = DeviceInfo {
        lba_count: 100,
        block_size: 512,
        media_ro: false,
    };

    #[test]
    fn request_round_trips_through_the_invocation_payload() {
        let req = Request {
            opcode: GIO_OP_WRITE,
            tag: 0xDEAD_BEEF,
            lba: 42,
            count: 8,
            frame_cap: 7,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [GIO_OP_WRITE, 0xDEAD_BEEF, 42, 8]);
        assert_eq!(caps[0], 7);
        assert_eq!(caps[1], VOID_CAP);
        assert_eq!(Request::decode(&data, &caps), req);
    }

    #[test]
    fn absent_frame_arrives_as_void_cap() {
        // Capability id 0 is a real id; "no frame" is VOID_CAP explicitly.
        let req = Request::decode(&[GIO_OP_READ, 0, 0, 1], &[VOID_CAP, 0, 0, 0]);
        assert_eq!(req.frame_cap, VOID_CAP);
        let req = Request::decode(&[GIO_OP_READ, 0, 0, 1], &[0, 0, 0, 0]);
        assert_eq!(req.frame_cap, 0, "cap id 0 passes through untouched");
    }

    #[test]
    fn validation_rejects_out_of_bounds_and_writes_to_ro_media() {
        // In bounds: ok.
        assert_eq!(
            Request {
                opcode: GIO_OP_READ,
                tag: 0,
                lba: 90,
                count: 10,
                frame_cap: VOID_CAP
            }
            .validate(&DISK),
            Ok(())
        );
        // Past the end.
        assert_eq!(
            Request {
                opcode: GIO_OP_READ,
                tag: 0,
                lba: 91,
                count: 10,
                frame_cap: VOID_CAP
            }
            .validate(&DISK),
            Err(GIO_E_BOUNDS)
        );
        // Overflow of lba + count.
        assert_eq!(
            Request {
                opcode: GIO_OP_READ,
                tag: 0,
                lba: u64::MAX,
                count: 1,
                frame_cap: VOID_CAP
            }
            .validate(&DISK),
            Err(GIO_E_BOUNDS)
        );
        // Zero count.
        assert_eq!(
            Request {
                opcode: GIO_OP_WRITE,
                tag: 0,
                lba: 0,
                count: 0,
                frame_cap: VOID_CAP
            }
            .validate(&DISK),
            Err(GIO_E_BOUNDS)
        );
        // Write to a read-only medium.
        let ro = DeviceInfo {
            lba_count: 100,
            block_size: 512,
            media_ro: true,
        };
        assert_eq!(
            Request {
                opcode: GIO_OP_WRITE,
                tag: 0,
                lba: 0,
                count: 1,
                frame_cap: VOID_CAP
            }
            .validate(&ro),
            Err(GIO_E_MEDIA_RO)
        );
        // Unknown opcode.
        assert_eq!(
            Request {
                opcode: 99,
                tag: 0,
                lba: 0,
                count: 0,
                frame_cap: VOID_CAP
            }
            .validate(&DISK),
            Err(GIO_E_BAD_OPCODE)
        );
    }

    #[test]
    fn info_round_trips_through_result1_including_ro_media() {
        let reply = Reply::info(5, &DISK);
        assert_eq!(reply.result0, 100);
        assert_eq!(reply.result1, 512);
        let back = DeviceInfo::decode_result1(reply.result1).unwrap();
        assert_eq!(back.block_size, 512);
        assert!(!back.media_ro);

        let ro = DeviceInfo {
            lba_count: 1,
            block_size: 4096,
            media_ro: true,
        };
        let back = DeviceInfo::decode_result1(Reply::info(0, &ro).result1).unwrap();
        assert_eq!(back.block_size, 4096);
        assert!(back.media_ro);
    }

    #[test]
    fn a_zero_block_size_is_not_a_volume() {
        assert!(DeviceInfo::decode_result1(0).is_none());
        assert!(DeviceInfo::decode_result1(GIO_INFO_MEDIA_RO).is_none());
    }

    #[test]
    fn transfer_bytes_overflow_is_caught() {
        assert_eq!(DISK.transfer_bytes(2), Some(1024));
        assert_eq!(DISK.transfer_bytes(u64::MAX), None);
    }

    #[test]
    fn reply_encodes_and_decodes() {
        let reply = Reply::transferred(0xAB, 16);
        let mut data = [0u64; 4];
        reply.encode(&mut data);
        assert_eq!(data, [0xAB, GIO_OK, 16, 0]);
        assert_eq!(Reply::decode(&data), reply);

        let err = Reply::err(1, GIO_E_IO);
        err.encode(&mut data);
        assert_eq!(Reply::decode(&data), err);
        assert_eq!(
            format!("{}", err.status),
            "6",
            "the stable code is the payload, not a name"
        );
    }

    #[test]
    fn status_codes_are_stable() {
        assert_eq!(GIO_OK, 0);
        assert_eq!(GIO_E_BAD_OPCODE, 1);
        assert_eq!(GIO_E_BOUNDS, 2);
        assert_eq!(GIO_E_NO_BUFFER, 3);
        assert_eq!(GIO_E_BUFFER_RANGE, 4);
        assert_eq!(GIO_E_MEDIA_RO, 5);
        assert_eq!(GIO_E_IO, 6);
        assert_eq!(GIO_E_REFUSED, 7);
    }

    #[test]
    fn opcode_values_are_stable() {
        // The wire values are the ABI: never renumbered, only appended.
        assert_eq!(GIO_OP_INFO, 1);
        assert_eq!(GIO_OP_READ, 2);
        assert_eq!(GIO_OP_WRITE, 3);
        assert_eq!(GIO_OP_FLUSH, 4);
        assert_eq!(GIO_OP_WRITE_FUA, 5);
    }

    #[test]
    fn write_fua_round_trips_through_the_invocation_payload() {
        let req = Request {
            opcode: GIO_OP_WRITE_FUA,
            tag: 0xC0FFEE,
            lba: 7,
            count: 3,
            frame_cap: 9,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [GIO_OP_WRITE_FUA, 0xC0FFEE, 7, 3]);
        assert_eq!(Request::decode(&data, &caps), req);
        // The success reply is the WRITE shape: full transfer, zeroed r1.
        assert_eq!(Reply::transferred(0xC0FFEE, 3), Reply::ok(0xC0FFEE, 3, 0));
    }

    #[test]
    fn write_fua_validates_like_write() {
        // In bounds on writable media: ok.
        assert_eq!(
            Request {
                opcode: GIO_OP_WRITE_FUA,
                tag: 0,
                lba: 90,
                count: 10,
                frame_cap: 1
            }
            .validate(&DISK),
            Ok(())
        );
        // Past the end.
        assert_eq!(
            Request {
                opcode: GIO_OP_WRITE_FUA,
                tag: 0,
                lba: 91,
                count: 10,
                frame_cap: 1
            }
            .validate(&DISK),
            Err(GIO_E_BOUNDS)
        );
        // Zero count.
        assert_eq!(
            Request {
                opcode: GIO_OP_WRITE_FUA,
                tag: 0,
                lba: 0,
                count: 0,
                frame_cap: 1
            }
            .validate(&DISK),
            Err(GIO_E_BOUNDS)
        );
        // Read-only medium (the barrier never bends the authority rule).
        let ro = DeviceInfo {
            lba_count: 100,
            block_size: 512,
            media_ro: true,
        };
        assert_eq!(
            Request {
                opcode: GIO_OP_WRITE_FUA,
                tag: 0,
                lba: 0,
                count: 1,
                frame_cap: 1
            }
            .validate(&ro),
            Err(GIO_E_MEDIA_RO)
        );
        // The opcode is known; a genuinely unknown one still is not.
        assert!(Request {
            opcode: GIO_OP_WRITE_FUA,
            tag: 0,
            lba: 0,
            count: 1,
            frame_cap: 1
        }
        .known_opcode());
        assert!(!Request {
            opcode: 6,
            tag: 0,
            lba: 0,
            count: 1,
            frame_cap: 1
        }
        .known_opcode());
    }
}
