//! The Mimoza wire, v2: the message-register file, the doorbell word,
//! and the conversation ring.
//!
//! # Why the wire survives the port
//!
//! The servers' wire codecs (`include/abi/fs`, `include/abi/gio`, …) encode their
//! protocols into a ten-register message file plus capability slots —
//! a format designed for the old kernel's single-trap invocation. The
//! port keeps that format byte-for-byte (every codec, every dispatcher
//! and every host test survives unchanged) and changes only how a
//! message *travels*: a frame published into a shared ring, announced
//! by a doorbell word on a channel, capabilities riding the channel's
//! cap-in-message facility (the "cap train").
//!
//! # The conversation ring
//!
//! One frame range, mapped into both endpoints' address spaces
//! (`MEM_ALLOC` by the client, `MEM_MAP` by both — the kernel's
//! mediator-right pattern). Slots are **in-out**: the server's reply
//! overwrites the request's slot, exactly like the old CALL/RETURN
//! pairing, so a slot's lifetime is one round trip and no separate
//! reply ring is needed.
//!
//! ```text
//!   +0    RingHeader (128 bytes: magic, geometry, head/tail)
//!   +128  Slot[0] .. Slot[SLOTS-1]   (SLOT_BYTES each)
//! ```
//!
//! The client publishes with `req_tail` (release); the server consumes
//! through `req_head` (acquire) — the Vyukov discipline the kernel's
//! own channel rings use. One doorbell may cover a whole batch: the
//! server drains every published slot it finds, the client only needs
//! one `IPC_SEND` per *batch*, not per message.
//!
//! # The doorbell word
//!
//! `IPC_SEND` carries one `u64` value and one optional capability.
//! The value is packed:
//!
//! ```text
//!   bits 63..56  KIND      CONNECT / REQ / NOTIFY / TRAIN / DONE
//!   bits 55..48  CAPS      caps that follow in the train (0..=4)
//!   bits 47..32  SEQ       per-publisher sequence (diagnostics)
//!   bits 31..0   AUX       slot index / line word / cookie
//! ```
//!
//! CAPS counts what the sender put into its words, one cap a word. The
//! kernel delivers a word without its cap when the object died on the way
//! (the answer to a launch whose program has already ended), so a receiver
//! counts words, never caps ([`ridden_cap`]): no further word comes for it.
//! A client finds that place [`VOID_CAP`], as if the answer had none; a
//! server finds [`DEAD_CAP`], because a request without a cap may mean
//! something else than one with it.

use core::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// The message-register file (the unchanged Mimoza wire container)
// ---------------------------------------------------------------------------

/// The ten message registers (`r1..r10`) of the invocation ABI.
///
/// `r[0]` is logical `r1` (the target / first argument / first
/// result), …, `r[9]` is `r10` (the reply slot). Byte-identical to the
/// old `libmimoza::msg::MsgRegs` — the codecs and dispatchers of the
/// whole userspace build their messages in this file.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MsgRegs {
    /// `r[0]` = `r1` … `r[9]` = `r10`.
    pub r: [u64; 10],
}

impl MsgRegs {
    /// A zeroed file (every message register `0`).
    pub const ZEROED: MsgRegs = MsgRegs { r: [0; 10] };

    /// A file with only `r1` set (the single-argument messages).
    pub const fn r1(target: u64) -> MsgRegs {
        MsgRegs { r: [target, 0, 0, 0, 0, 0, 0, 0, 0, 0] }
    }

    /// A CALL/SEND/RETURN message: `r1` target, `r2..r5` data,
    /// `r6..r9` capabilities.
    pub const fn invocation(target: u64, data: [u64; 4], caps: [u64; 4]) -> MsgRegs {
        MsgRegs {
            r: [
                target, data[0], data[1], data[2], data[3], caps[0], caps[1], caps[2], caps[3], 0,
            ],
        }
    }
}

impl Default for MsgRegs {
    fn default() -> Self {
        MsgRegs::ZEROED
    }
}

impl core::fmt::Debug for MsgRegs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MsgRegs {{")?;
        for (i, v) in self.r.iter().enumerate() {
            write!(f, " r{}: {:#x},", i + 1, v)?;
        }
        write!(f, " }}")
    }
}

// ---------------------------------------------------------------------------
// The doorbell word
// ---------------------------------------------------------------------------

/// Doorbell kinds (the top byte of the word).
pub mod door {
    /// Session setup, first message (on the service door): the reply
    /// channel's sender rides it (moved). The server answers ACCEPT on
    /// that lane.
    pub const CONNECT: u64 = 1;
    /// Session setup, last message (on the connection's own sender,
    /// the one ACCEPT conveyed): the ring frame rides it (copied);
    /// AUX = its page count.
    pub const CONNECT_REPLY: u64 = 2;
    /// A request frame is published at AUX; CAPS caps follow the train.
    pub const REQ: u64 = 3;
    /// Extra capabilities of a request/reply train.
    pub const TRAIN: u64 = 4;
    /// A notification frame is published at AUX (no reply expected).
    pub const NOTIFY: u64 = 5;
    /// The reply for slot AUX is published; r0 rides the word's low
    /// half when it fits, CAPS caps may follow.
    pub const DONE: u64 = 6;
    /// IRQ-line word: AUX is the line's badge (no ring slot).
    pub const IRQ: u64 = 7;
    /// Session teardown: on the doorbell the client is going away; on
    /// the reply lane the server refused or dropped the connection.
    pub const BYE: u64 = 8;
    /// The server's answer to CONNECT (on the reply lane): CAPS = 1
    /// conveys the connection's own sender — a badge of its own, so
    /// connections of one identity never share (or clobber) a ring;
    /// CAPS = 0 keeps the service sender (a server without door-mint
    /// authority: one connection per identity).
    pub const ACCEPT: u64 = 9;
    /// A liveness probe on the reply lane. The server loop no longer
    /// sends it (2026-12-14: it asks the kernel about the lane's cap —
    /// probes filled an idle client's lane); clients still drop it
    /// wherever they wait.
    pub const PROBE: u64 = 10;

    /// Every kind, for validation.
    pub const ALL: [u64; 10] = [
        CONNECT,
        CONNECT_REPLY,
        REQ,
        TRAIN,
        NOTIFY,
        DONE,
        IRQ,
        BYE,
        ACCEPT,
        PROBE,
    ];
}

/// The badge mark of a server-minted connection sender: both top bits.
/// Identity badges (init's brands, a server's minted principals) never
/// set both — an 8-byte ASCII brand leaves bit 63 clear, and the marked
/// identities (`1 << 63 | word`: srv-input's sources, exec's death
/// watch) leave bit 62 clear. A CONNECT under a marked badge refuses.
pub const CONN_BADGE: u64 = 3 << 62;

/// Whether a badge is a server-minted connection's.
pub const fn is_conn_badge(badge: u64) -> bool {
    badge & CONN_BADGE == CONN_BADGE
}

/// The "no capability" marker for train slots (mirrors the wire's
/// `VOID_CAP`: cap id 0 is a real id, never "no cap").
pub const VOID_CAP: u64 = u64::MAX;

/// The cap a request announced and whose object died on the way: a reference
/// the kernel never gives out (it has no such type), so whatever a server
/// does with it is refused, as it would be had the object died a moment
/// later. It is not [`VOID_CAP`]: "no session of its own" makes a launch take
/// the launcher's, and a narrower one that died must not turn into that.
pub const DEAD_CAP: u64 = VOID_CAP & !crate::caps::OWNED_TAG;

/// The cap one announced word brought (`buf` as the kernel fills it: the
/// count, then the handles); `None` when it died on the way.
pub(crate) const fn ridden_cap(buf: &[usize; 5]) -> Option<u64> {
    if buf[0] == 0 { None } else { Some(buf[1] as u64) }
}

/// Packs a doorbell word.
pub const fn doorbell(kind: u64, caps: u64, seq: u64, aux: u64) -> u64 {
    ((kind & 0xFF) << 56)
        | ((caps & 0xFF) << 48)
        | ((seq & 0xFFFF) << 32)
        | (aux & 0xFFFF_FFFF)
}

/// Unpacks a doorbell word into `(kind, caps, seq, aux)`.
pub const fn doorbell_split(word: u64) -> (u64, u64, u64, u64) {
    (
        (word >> 56) & 0xFF,
        (word >> 48) & 0xFF,
        (word >> 32) & 0xFFFF,
        word & 0xFFFF_FFFF,
    )
}

// ---------------------------------------------------------------------------
// The conversation ring
// ---------------------------------------------------------------------------

/// Ring magic: `"MZRING02"` little-endian.
pub const RING_MAGIC: u64 = u64::from_le_bytes(*b"MZRING02");

/// One slot's byte size (a power of two; see [`SLOT_WORDS`]).
pub const SLOT_BYTES: usize = 128;
/// The slot as words: header (2) + regs (10) + caps (4) = 16 words.
pub const SLOT_WORDS: usize = SLOT_BYTES / 8;
/// Slot capacity. The frame must hold the 64-byte header plus
/// `SLOTS * SLOT_BYTES` bytes: one order-1 `MEM_ALLOC` (8 KiB) fits
/// with room to spare, and the power-of-two count keeps the index
/// mask arithmetic exact.
pub const SLOTS: usize = 32;
/// The header size (bytes) — the slots start right after it. The
/// header is 16 words (128 bytes): the `align(64)` discipline keeps
/// every cache line of the counter pair on its own line.
pub const HEADER_BYTES: usize = 128;
/// Allocation geometry of a session conversation ring.
pub const RING_ORDER: usize = 1;
pub const RING_PAGES: usize = 1 << RING_ORDER;

/// The per-slot header word layout: `[len: u32][seq: u32]` in word 0,
/// the frame kind in word 1, then the ten registers, then the four
/// capability placeholders (the *actual* capability handles arrive by
/// train and are recorded here by the receiving side — a handle
/// written into shared memory is meaningless across address spaces).
pub mod slot {
    /// Word 0 of a slot: `[len: u16][flags: u16][seq: u32]`.
    ///
    /// `len` — payload length in words after the two header words
    /// (10 regs + 4 caps are always present; `len` future-proofs
    /// variable payloads). `flags` — `F_NO_REPLY` for fire-and-forget
    /// frames.
    pub const F_NO_REPLY: u16 = 1;
}

/// The ring header: 64 bytes, then the slots.
///
/// Counter discipline (Vyukov, as the kernel's channel rings): the
/// publisher owns `tail`, the consumer owns `head`, both monotonic
/// wrapping `u64`s; occupancy is `tail - head`, slots index
/// `counter & (SLOTS-1)`. The release store that publishes a slot
/// happens *after* the slot bytes are written; the consumer's acquire
/// load that observes a new tail happens *before* reading the slot.
#[repr(C, align(64))]
pub struct RingHeader {
    /// [`RING_MAGIC`] — the frame contract.
    pub magic: u64,
    /// The slot count (a power of two; validated on bind).
    pub slots: u64,
    /// The slot byte size (validated on bind).
    pub slot_bytes: u64,
    /// Consumer position (the server's next slot to handle).
    pub head: AtomicU64,
    /// Publisher position (one past the last published slot).
    pub tail: AtomicU64,
    /// Publisher-side try-lock: one frame in flight per publisher
    /// (v1, matching the kernel's URPC runtime; see PORT.md).
    pub publish_lock: AtomicU64,
    /// Reserved (future: reply window hints, epoch) — pads the header
    /// to [`HEADER_BYTES`].
    pub _rsv: [u64; 10],
}

impl RingHeader {
    /// Reinterprets a mapped ring frame's base as the header.
    ///
    /// # Safety
    /// `base` must be the start of a live mapping of a conversation
    /// ring frame in *this* address space.
    pub unsafe fn at(base: usize) -> &'static RingHeader {
        // SAFETY: caller guarantees `base` is a valid ring frame mapping
        unsafe { &*(base as *const RingHeader) }
    }

    /// The mutable twin (the connect-time stamping — the frame is
    /// exclusive to the stamping process at that point).
    ///
    /// # Safety
    /// `base` must be a live, exclusively-owned ring mapping.
    pub unsafe fn at_mut(base: usize) -> &'static mut RingHeader {
        // SAFETY: caller guarantees `base` is a valid, exclusively-owned ring frame mapping
        unsafe { &mut *(base as *mut RingHeader) }
    }

    /// Checks the frame contract (magic and geometry); returns the
    /// header reference on success.
    ///
    /// # Safety
    /// Same as [`RingHeader::at`].
    pub unsafe fn validate(base: usize) -> Result<&'static RingHeader, RingError> {
        // SAFETY: caller guarantees the live ring mapping.
        let h = unsafe { Self::at(base) };
        if h.magic != RING_MAGIC
            || h.slots != SLOTS as u64
            || h.slot_bytes != SLOT_BYTES as u64
        {
            return Err(RingError::BadLayout);
        }
        Ok(h)
    }

    /// The address of slot `idx`.
    pub fn slot_addr(&self, idx: u64) -> usize {
        (self as *const RingHeader as usize) + HEADER_BYTES
            + (idx as usize & (SLOTS - 1)) * SLOT_BYTES
    }

    /// How many slots are published but not yet consumed.
    pub fn pending(&self) -> u64 {
        self.tail.load(Ordering::Acquire)
            .wrapping_sub(self.head.load(Ordering::Relaxed))
    }
}

/// Why a ring operation refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingError {
    /// The frame is not a conversation ring (magic/geometry mismatch).
    BadLayout,
    /// Every slot is occupied (the consumer is behind; try again).
    Full,
    /// Another publication is in flight (v1's single-publisher lock).
    Busy,
}

// ---------------------------------------------------------------------------
// The slot codec (host-testable, zero unsafe on the codec path)
// ---------------------------------------------------------------------------

/// The message frame a slot carries: the request/reply body plus the
/// receiving side's record of which train caps landed in which slots.
#[derive(Clone, Copy, Debug, Default)]
pub struct SlotFrame {
    /// The doorbell kind this frame was announced with (`REQ`/`NOTIFY`).
    pub kind: u64,
    /// The publisher's sequence (diagnostics; echo unchanged).
    pub seq: u64,
    /// The `F_NO_REPLY` flag (fire-and-forget).
    pub no_reply: bool,
    /// The message registers `r1..r10`.
    pub regs: MsgRegs,
    /// Capability slots: what the *receiver* recorded from the train
    /// (indices into its own cap table — never the publisher's ids).
    pub caps: [u64; 4],
}

impl SlotFrame {
    /// An empty frame (kind `REQ`, all-zero registers, no caps).
    pub const fn empty() -> Self {
        Self {
            kind: door::REQ,
            seq: 0,
            no_reply: false,
            regs: MsgRegs::ZEROED,
            caps: [VOID_CAP; 4],
        }
    }

    /// Encodes the frame into `words` (a slot's 16 words). Returns
    /// `None` if the slice is not exactly [`SLOT_WORDS`] long.
    pub fn encode(&self, words: &mut [u64]) -> Option<()> {
        if words.len() != SLOT_WORDS {
            return None;
        }
        let flags = if self.no_reply { slot::F_NO_REPLY } else { 0 };
        words[0] = ((flags as u64) << 32) | (self.seq & 0xFFFF_FFFF);
        words[1] = self.kind;
        words[2..12].copy_from_slice(&self.regs.r);
        words[12..16].copy_from_slice(&self.caps);
        Some(())
    }

    /// Decodes a frame from `words`. `cap_override` replaces the
    /// encoded cap words — the receiver owns those slots and writes
    /// what its train actually delivered (`None` keeps the encoded
    /// words, for host tests).
    pub fn decode(words: &[u64], cap_override: Option<[u64; 4]>) -> Option<Self> {
        if words.len() != SLOT_WORDS {
            return None;
        }
        let flags = (words[0] >> 32) as u16;
        Some(Self {
            kind: words[1],
            seq: words[0] & 0xFFFF_FFFF,
            no_reply: flags & slot::F_NO_REPLY != 0,
            regs: MsgRegs { r: words[2..12].try_into().ok()? },
            caps: cap_override.unwrap_or(words[12..16].try_into().ok()?),
        })
    }
}

// ---------------------------------------------------------------------------
// The publisher/consumer halves (the only ring code that touches atoms)
// ---------------------------------------------------------------------------

/// The publishing half of a conversation ring (the client of a
/// synchronous call, or a notifier).
pub struct RingPublish<'a> {
    header: &'a RingHeader,
}

impl<'a> RingPublish<'a> {
    /// Binds to a validated header.
    pub fn bind(header: &'a RingHeader) -> Self {
        Self { header }
    }

    /// Publishes one frame: claims the single-publisher lock, writes
    /// the slot at `tail`, releases `tail`. The doorbell's AUX word
    /// for this publication is returned (the slot index) — the caller
    /// sends it after this returns.
    pub fn publish(&self, frame: &SlotFrame) -> Result<u64, RingError> {
        let Ok(counter) = self.publish_with(frame, |_| Ok::<(), core::convert::Infallible>(()))?;
        Ok(counter)
    }

    /// Publish before notifying so a woken server can read the slot.
    /// A failed notification leaves the slot unannounced and reusable.
    pub(crate) fn publish_with<E>(
        &self,
        frame: &SlotFrame,
        notify: impl FnOnce(u64) -> Result<(), E>,
    ) -> Result<Result<u64, E>, RingError> {
        let h = self.header;
        if h
            .publish_lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(RingError::Busy);
        }
        let tail = h.tail.load(Ordering::Relaxed);
        if tail.wrapping_sub(h.head.load(Ordering::Acquire)) >= SLOTS as u64 {
            h.publish_lock.store(0, Ordering::Release);
            return Err(RingError::Full);
        }
        let slot = h.slot_addr(tail);
        // SAFETY: the slot lies inside the mapped ring frame; the
        // publisher lock serializes writers; the consumer will only
        // look after the release store below.
        let words = unsafe { core::slice::from_raw_parts_mut(slot as *mut u64, SLOT_WORDS) };
        frame.encode(words).expect("slot geometry is fixed");
        h.tail.store(tail.wrapping_add(1), Ordering::Release);
        let sent = notify(tail);
        if sent.is_err() {
            h.tail.store(tail, Ordering::Release);
        }
        h.publish_lock.store(0, Ordering::Release);
        Ok(sent.map(|()| tail))
    }
}

/// The consuming half of a conversation ring (the server draining
/// published slots, or a client reading its reply).
pub struct RingConsume<'a> {
    header: &'a RingHeader,
}

impl<'a> RingConsume<'a> {
    /// Binds to a validated header.
    pub fn bind(header: &'a RingHeader) -> Self {
        Self { header }
    }

    /// Reads the slot at `counter` without consuming it (the reply
    /// path: the client re-reads its own in-out slot).
    ///
    /// # Safety
    /// `counter` must be a slot this publisher previously published
    /// and that has not been overwritten since.
    pub unsafe fn peek(&self, counter: u64, cap_override: Option<[u64; 4]>) -> Option<SlotFrame> {
        // SAFETY: the caller pins the slot (published by this
        // publisher, not overwritten since).
        unsafe {
            let words = core::slice::from_raw_parts(
                self.header.slot_addr(counter) as *const u64,
                SLOT_WORDS,
            );
            SlotFrame::decode(words, cap_override)
        }
    }

    /// Consume the frame named by the doorbell. Earlier slots without
    /// a doorbell can be skipped, including those left by older clients.
    pub(crate) fn take_announced(
        &self,
        kind: u64,
        seq: u64,
        aux: u64,
        caps: Option<[u64; 4]>,
    ) -> Option<(u64, SlotFrame)> {
        let h = self.header;
        let head = h.head.load(Ordering::Relaxed);
        let pending = h.tail.load(Ordering::Acquire).wrapping_sub(head);
        let distance = u64::from((aux as u32).wrapping_sub(head as u32));
        if pending > SLOTS as u64 || distance >= pending {
            return None;
        }
        let counter = head.wrapping_add(distance);
        // The matching doorbell was sent successfully, so the publisher
        // cannot retract this slot. Head still pins it.
        let frame = unsafe { self.peek(counter, caps) }?;
        if (frame.kind, frame.seq) != (kind, seq) {
            return None;
        }
        h.head.store(counter.wrapping_add(1), Ordering::Release);
        Some((counter, frame))
    }

    /// Takes the next published frame (acquire-loads `tail`, copies
    /// the slot out, bumps `head`). `None` when nothing is pending.
    /// The returned counter identifies the slot (the reply target).
    pub fn take(&self, cap_override: Option<[u64; 4]>) -> Option<(u64, SlotFrame)> {
        let h = self.header;
        let head = h.head.load(Ordering::Relaxed);
        let tail = h.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        // SAFETY: `head < tail`, so the slot was published (the
        // publisher's release store is observed by the acquire above)
        // and no publisher will touch it until head passes it.
        let words =
            unsafe { core::slice::from_raw_parts(h.slot_addr(head) as *const u64, SLOT_WORDS) };
        let frame = SlotFrame::decode(words, cap_override)?;
        h.head.store(head.wrapping_add(1), Ordering::Release);
        Some((head, frame))
    }
}

// ---------------------------------------------------------------------------
// Host tests: the codec and the counter discipline, no syscalls
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A ring frame with contract alignment (like a real mapped page).
    #[repr(align(64))]
    struct TestFrame([u8; HEADER_BYTES + SLOTS * SLOT_BYTES]);

    impl TestFrame {
        fn new() -> Self {
            let mut f = TestFrame([0; HEADER_BYTES + SLOTS * SLOT_BYTES]);
            f.install(RING_MAGIC, SLOTS as u64, SLOT_BYTES as u64);
            f
        }

        fn install(&mut self, magic: u64, slots: u64, slot_bytes: u64) {
            let mut w = |off: usize, v: u64| {
                self.0[off..off + 8].copy_from_slice(&v.to_le_bytes());
            };
            w(0, magic);
            w(8, slots);
            w(16, slot_bytes);
        }

        fn header(&self) -> &RingHeader {
            // SAFETY: test-local frame, aligned, header at base.
            unsafe { RingHeader::at(self.0.as_ptr() as usize) }
        }
    }

    #[test]
    fn doorbell_roundtrip_all_kinds() {
        for kind in door::ALL {
            let word = doorbell(kind, 3, 0xBEEF, 0x1234_5678);
            let (k, caps, seq, aux) = doorbell_split(word);
            assert_eq!((k, caps, seq, aux), (kind, 3, 0xBEEF, 0x1234_5678));
        }
        // Saturation: every field masks to its width.
        let word = doorbell(u64::MAX, u64::MAX, u64::MAX, u64::MAX);
        let (k, caps, seq, aux) = doorbell_split(word);
        assert_eq!((k, caps, seq, aux), (0xFF, 0xFF, 0xFFFF, 0xFFFF_FFFF));
    }

    #[test]
    fn slot_frame_codec_roundtrip() {
        let frame = SlotFrame {
            kind: door::REQ,
            seq: 77,
            no_reply: false,
            regs: MsgRegs::invocation(
                0x1000,
                [1, 2, 3, 4],
                [0xAA, 0xBB, VOID_CAP, VOID_CAP],
            ),
            caps: [9, 8, VOID_CAP, VOID_CAP],
        };
        let mut words = [0u64; SLOT_WORDS];
        frame.encode(&mut words).unwrap();
        let back = SlotFrame::decode(&words, None).unwrap();
        assert_eq!(back.kind, door::REQ);
        assert_eq!(back.seq, 77);
        assert!(!back.no_reply);
        assert_eq!(back.regs.r[..4], [0x1000, 1, 2, 3]);
        assert_eq!(back.caps, [9, 8, VOID_CAP, VOID_CAP]);

        // A no-reply frame keeps its flag through the codec.
        let mut nf = frame;
        nf.no_reply = true;
        nf.encode(&mut words).unwrap();
        assert!(SlotFrame::decode(&words, None).unwrap().no_reply);

        // The cap override is the receiver's record, not the wire's.
        let overridden = SlotFrame::decode(&words, Some([5, 6, 7, 8])).unwrap();
        assert_eq!(overridden.caps, [5, 6, 7, 8]);

        // Wrong-length buffers refuse.
        assert!(frame.encode(&mut [0u64; 8]).is_none());
        assert!(SlotFrame::decode(&[0u64; 8], None).is_none());
    }

    #[test]
    fn ring_geometry_is_powers_of_two() {
        assert!(SLOTS.is_power_of_two());
        assert!(SLOT_BYTES.is_power_of_two());
        assert_eq!(SLOT_WORDS * 8, SLOT_BYTES);
        // An order-1 frame (8 KiB) holds header + all slots.
        assert!(HEADER_BYTES + SLOTS * SLOT_BYTES <= RING_PAGES * 4096);
        assert!(HEADER_BYTES + SLOTS * SLOT_BYTES > (RING_PAGES / 2) * 4096);
        assert_eq!(core::mem::size_of::<RingHeader>(), HEADER_BYTES);
        assert_eq!(HEADER_BYTES, 128);
    }

    #[test]
    fn validate_rejects_bad_frames() {
        let mut f = TestFrame::new();
        let base = f.0.as_ptr() as usize;
        // SAFETY: test-local well-aligned frame.
        assert!(unsafe { RingHeader::validate(base) }.is_ok());
        f.install(0xDEAD, SLOTS as u64, SLOT_BYTES as u64);
        assert_eq!(
            unsafe { RingHeader::validate(base) }.err(),
            Some(RingError::BadLayout)
        );
        f.install(RING_MAGIC, SLOTS as u64 + 1, SLOT_BYTES as u64);
        assert_eq!(
            unsafe { RingHeader::validate(base) }.err(),
            Some(RingError::BadLayout)
        );
    }

    #[test]
    fn failed_notification_gives_the_slot_back() {
        let frame = TestFrame::new();
        let header = frame.header();
        let publisher = RingPublish::bind(header);
        for _ in 0..SLOTS {
            let result = publisher.publish_with(&SlotFrame::default(), |counter| {
                assert_eq!(counter, 0);
                Err("channel full")
            });
            assert_eq!(result, Ok(Err("channel full")));
            assert_eq!(header.pending(), 0);
        }
        assert_eq!(publisher.publish(&SlotFrame::default()), Ok(0));
    }

    #[test]
    fn publish_take_roundtrip_and_batching() {
        let f = TestFrame::new();
        let h = f.header();
        let pub_half = RingPublish::bind(h);
        let con_half = RingConsume::bind(h);

        // Publish three frames, consume in order.
        for i in 0..3u64 {
            let frame = SlotFrame {
                kind: door::REQ,
                seq: i,
                no_reply: false,
                regs: MsgRegs::r1(0x100 + i),
                caps: [VOID_CAP; 4],
            };
            assert_eq!(pub_half.publish(&frame), Ok(i));
        }
        assert_eq!(h.pending(), 3);
        for i in 0..3u64 {
            let (counter, frame) = con_half.take(None).unwrap();
            assert_eq!(counter, i);
            assert_eq!(frame.seq, i);
            assert_eq!(frame.regs.r[0], 0x100 + i);
        }
        assert_eq!(h.pending(), 0);
        assert!(con_half.take(None).is_none());
    }

    #[test]
    fn ring_fills_and_recovers() {
        let f = TestFrame::new();
        let h = f.header();
        let pub_half = RingPublish::bind(h);
        let con_half = RingConsume::bind(h);

        // Fill every slot.
        for i in 0..SLOTS as u64 {
            assert_eq!(
                pub_half.publish(&SlotFrame {
                    kind: door::REQ,
                    seq: i,
                    no_reply: false,
                    regs: MsgRegs::r1(i),
                    caps: [VOID_CAP; 4],
                }),
                Ok(i)
            );
        }
        // One more: full.
        assert_eq!(
            pub_half.publish(&SlotFrame::empty()),
            Err(RingError::Full)
        );
        // Drain half; the freed slots come back (wrap-around works).
        for _ in 0..16 {
            assert!(con_half.take(None).is_some());
        }
        for i in 0..16u64 {
            assert_eq!(
                pub_half.publish(&SlotFrame {
                    kind: door::REQ,
                    seq: 100 + i,
                    no_reply: false,
                    regs: MsgRegs::r1(i),
                    caps: [VOID_CAP; 4],
                })
                    .err(),
                None
            );
        }
        assert_eq!(h.pending(), SLOTS as u64);
    }

    #[test]
    fn in_out_slot_reply_visibility() {
        // The old CALL/RETURN pairing: the reply overwrites the
        // request slot; the client peeks its own slot after DONE.
        let f = TestFrame::new();
        let h = f.header();
        let pub_half = RingPublish::bind(h);
        let con_half = RingConsume::bind(h);

        let req = SlotFrame {
            kind: door::REQ,
            seq: 5,
            no_reply: false,
            regs: MsgRegs::r1(0x2000),
            caps: [VOID_CAP; 4],
        };
        let counter = pub_half.publish(&req).unwrap();
        let (seen, frame) = con_half.take(None).unwrap();
        assert_eq!(seen, counter);
        assert_eq!(frame.regs.r[0], 0x2000);

        // The server writes its reply into that slot (in-out).
        let reply = SlotFrame {
            kind: door::DONE,
            seq: 5,
            no_reply: true,
            regs: MsgRegs::r1(0),
            caps: [42, VOID_CAP, VOID_CAP, VOID_CAP],
        };
        // SAFETY: the slot was published by this test and not reused.
        let words = unsafe {
            core::slice::from_raw_parts_mut(h.slot_addr(counter) as *mut u64, SLOT_WORDS)
        };
        reply.encode(words).unwrap();

        // The client peeks its own slot.
        // SAFETY: same slot, not reused.
        let back = unsafe { con_half.peek(counter, None) }.unwrap();
        assert_eq!(back.kind, door::DONE);
        assert_eq!(back.caps[0], 42);
    }
}
