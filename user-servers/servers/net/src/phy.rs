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

use crate::client::{FramePool, NicClient, Pipeline, RealPluginCall};

/// The phy: the client, the frame pool, the plugin pipeline.
pub struct NicPhy {
    pub client: NicClient,
    pub pool: FramePool,
    pub pipeline: Pipeline,
    /// The adapter's max packet (the `INFO` reply's bound — the MTU
    /// the ABI promises).
    pub max_packet: usize,
}

impl NicPhy {
    /// Whether the pool has a frame to spare (the transmit gate —
    /// no reservation, just the honest answer).
    fn has_slot(&self) -> bool {
        self.pool.book.take_probe()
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
        let sent = accepted && phy.client.tx(cap, len).is_ok();
        if !sent {
            phy.pool.book.put(slot);
        }
        answer
    }
}

impl Device for NicPhy {
    type RxToken<'a> = NicRx<'a>;
    type TxToken<'a> = NicTx<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        // One fetch attempt per poll: a free slot, one RX call, the
        // RX hook's verdict.
        let slot = self.pool.book.take()?;
        let cap = self.pool.caps[slot];
        // SAFETY: the slot is ours for the duration.
        match self.client.rx(cap) {
            Ok(len) => {
                let accepted =
                    self.pipeline
                        .rx_filter(&mut RealPluginCall, cap, len);
                if accepted {
                    let pool_ptr: *mut FramePool = &mut self.pool;
                    let phy_ptr: *mut NicPhy = self;
                    Some((
                        NicRx {
                            pool: pool_ptr,
                            slot,
                            len,
                            _life: core::marker::PhantomData,
                        },
                        NicTx {
                            phy: phy_ptr,
                            _life: core::marker::PhantomData,
                        },
                    ))
                } else {
                    // A silent drop — the frame is the stack's again.
                    self.pool.book.put(slot);
                    None
                }
            }
            Err(_) => {
                // Nothing to receive (or the device refused) — the
                // slot goes back, the poll reports empty.
                self.pool.book.put(slot);
                None
            }
        }
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if !self.has_slot() {
            return None; // no free frame — smoltcp retries next poll
        }
        Some(NicTx {
            phy: self,
            _life: core::marker::PhantomData,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.max_packet;
        caps
    }
}
