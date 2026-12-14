//! The smoltcp `phy::Device` over the NIC_ABI client: the token
//! pairs the stack needs, backed by the frame pool's slots. Every
//! packet byte crosses the ABI exactly once (the driver's slab →
//! our frame → smoltcp's socket buffer), and the plugin hooks sit at
//! the netfilter positions — `RX` before the stack, `TX` after it.
//!
//! The slot discipline: a token **reserves nothing** — `transmit`
//! only checks availability (smoltcp may drop a token unconsumed);
//! `consume` takes the slot, fills or reads it, and the book gets it
//! back on every path (the fail-closed verdicts release before the
//! caller's closure can observe the loss).

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

use nicabi::ring::StackEnd;

use crate::client::{FRAME_LEN, FramePool, NicClient, Pipeline, RealPluginCall};

/// The largest Ethernet frame on the wire (1500 bytes of IP and the
/// header). The driver's `max_packet` is its buffer, not the link's
/// limit: taken as the MTU it makes TCP offer and send segments the
/// network drops.
const ETHERNET_FRAME: usize = 1514;

/// The phy: the client, the frame pool, the plugin pipeline.
pub struct NicPhy {
    pub client: NicClient,
    pub pool: FramePool,
    pub pipeline: Pipeline,
    /// The adapter's max packet (the `INFO` reply's bound — the MTU
    /// the ABI promises).
    pub max_packet: usize,
    /// The packet ring the driver took (`ATTACH`). Without it every
    /// packet is a CALL.
    pub ring: Option<StackEnd>,
    /// Packets pushed since the last kick.
    pub pushed: bool,
}

impl NicPhy {
    /// Whether the pool has a frame to spare (the transmit gate —
    /// no reservation, just the honest answer).
    fn has_slot(&self) -> bool {
        self.pool.book.take_probe()
    }

    /// Before a poll: the driver's next packet wakes the stack again.
    /// `look` also asks the driver to look at its device now (it has no
    /// interrupt lane, or the heartbeat is due).
    pub fn begin(&mut self, look: bool) {
        if let Some(ring) = &self.ring {
            ring.rx.arm();
            if look {
                self.client.kick();
            }
        }
    }

    /// After a poll: one kick for everything it sent and for the room
    /// it made.
    pub fn flush(&mut self) {
        let Some(ring) = &self.ring else { return };
        let sent = core::mem::take(&mut self.pushed) && ring.tx.must_kick();
        let room = ring.rx.must_wake_producer();
        if (sent || room) && !self.client.kick() && sent {
            ring.tx.kick_failed();
            self.pushed = true;
        }
    }

    /// Whether a packet can be sent now.
    fn can_send(&mut self) -> bool {
        match self.ring.as_mut().map(|r| r.tx.has_room()) {
            None => true,
            Some(Ok(room)) => room,
            Some(Err(_)) => {
                self.ring_broke();
                true
            }
        }
    }

    /// The driver broke the ring's rules: back to CALLs.
    fn ring_broke(&mut self) {
        nomad::log::log(b"net: bad NIC ring");
        self.ring = None;
    }

    /// The next packet into a slot's frame.
    fn fetch(&mut self, slot: usize, cap: u64) -> Option<usize> {
        let Some(ring) = &mut self.ring else {
            return self.client.rx(cap).ok();
        };
        // SAFETY: the slot is the caller's.
        let frame = unsafe { self.pool.slice_mut(slot, FRAME_LEN) };
        match ring.rx.pop(frame) {
            Ok(len) => len,
            Err(_) => {
                self.ring_broke();
                None
            }
        }
    }

    /// Sends a slot's frame. A refusal is a lost packet: the protocols
    /// above send it again.
    fn send(&mut self, slot: usize, cap: u64, len: usize) {
        let Some(ring) = &mut self.ring else {
            let _ = self.client.tx(cap, len);
            return;
        };
        // SAFETY: the slot is the caller's.
        match ring.tx.push(unsafe { self.pool.slice(slot, len) }) {
            Ok(sent) => self.pushed |= sent,
            Err(_) => self.ring_broke(),
        }
    }
}

/// The received-packet token: the frame slot holds the bytes until
/// `consume` hands them to the stack. The pool rides as a raw
/// pointer — the pair's lifetime ties to the poll (the iface uses
/// the tokens strictly sequentially: the RX first, then the TX's
/// reply-in-place), the same discipline `ResolvedFrame` documents.
pub struct NicRx<'a> {
    pool: *mut FramePool,
    slot: usize,
    len: usize,
    _life: core::marker::PhantomData<&'a mut FramePool>,
}

// SAFETY: the token is the single-threaded server's own — it never
// crosses tasks.
unsafe impl Send for NicRx<'_> {}

impl RxToken for NicRx<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        // SAFETY: the pointer is the bring-up's own live mapping;
        // the token owns the slot for consume's duration.
        let pool = unsafe { &mut *self.pool };
        let packet = unsafe { pool.slice(self.slot, self.len) };
        let answer = f(packet);
        pool.book.put(self.slot);
        answer
    }
}

/// The transmit token: `consume` takes a free slot, builds the
/// packet in it, and hands the frame to the driver (the TX hook
/// filters first; a refused send returns the slot).
pub struct NicTx<'a> {
    phy: *mut NicPhy,
    _life: core::marker::PhantomData<&'a mut NicPhy>,
}

// SAFETY: the token is the single-threaded server's own.
unsafe impl Send for NicTx<'_> {}

impl TxToken for NicTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        // SAFETY: the pointer is the composition's one phy, alive
        // through the poll.
        let phy = unsafe { &mut *self.phy };
        let slot = phy
            .pool
            .book
            .take()
            .expect("the phy checked availability before handing the token out");
        let cap = phy.pool.caps[slot];
        // SAFETY: the slot is the token's own.
        let buffer = unsafe { phy.pool.slice_mut(slot, len) };
        let answer = f(buffer);
        // The TX hook: the fail-closed fold — a drop (or a refused
        // send) releases the frame; the sender retries.
        let accepted = phy.pipeline.tx_filter(&mut RealPluginCall, cap, len);
        if accepted {
            phy.send(slot, cap, len);
        }
        // Sent or refused, the driver keeps nothing: it copied the
        // packet out before it answered.
        phy.pool.book.put(slot);
        answer
    }
}

impl Device for NicPhy {
    type RxToken<'a> = NicRx<'a>;
    type TxToken<'a> = NicTx<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        // A received packet may ask for an answer: without room for it
        // the packet waits too.
        if !self.can_send() {
            return None;
        }
        // A frame the RX hook drops is skipped, not reported as "no
        // more": the driver re-arms its RX notification only when a
        // fetch answers EMPTY, so the drain must reach it.
        loop {
            let slot = self.pool.book.take()?;
            let cap = self.pool.caps[slot];
            let Some(len) = self.fetch(slot, cap) else {
                // Nothing to receive (or the device refused).
                self.pool.book.put(slot);
                return None;
            };
            if !self.pipeline.rx_filter(&mut RealPluginCall, cap, len) {
                self.pool.book.put(slot);
                continue;
            }
            let pool_ptr: *mut FramePool = &mut self.pool;
            let phy_ptr: *mut NicPhy = self;
            return Some((
                NicRx { pool: pool_ptr, slot, len, _life: core::marker::PhantomData },
                NicTx { phy: phy_ptr, _life: core::marker::PhantomData },
            ));
        }
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if !self.has_slot() || !self.can_send() {
            return None; // no frame or no room — smoltcp retries next poll
        }
        Some(NicTx {
            phy: self,
            _life: core::marker::PhantomData,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.max_packet.min(ETHERNET_FRAME);
        caps
    }
}
