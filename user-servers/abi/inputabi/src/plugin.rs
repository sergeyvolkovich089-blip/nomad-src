//! The loadable source-plugin descriptor (INPUT.md §12, D8): the
//! contract a driver **library** exports so its host can dlopen it
//! (libshared's `Shared*` API — the same load discipline
//! drvplugabi's plugin host rides) and run it as an in-process
//! input source — the second of the two driver shapes.
//!
//! # The two shapes
//!
//! * the **task** — SRV.Dev's spawn pipeline: the birthright tranche
//!   (the device grant, the BAR frames, the line, the pool) is the
//!   driver's own, and srv-input opens it through the Dev catalog
//!   (D2). Every hardware driver boots in this shape today.
//! * the **library** — this contract: the host (srv-input, or any
//!   application with a source of its own) dlopens the object,
//!   witnesses the register file it already mapped, and drives the
//!   plugin from its own loop. The plugin shares the host's task —
//!   and its fate (the isolation answer stays the task shape).
//!
//! # Why doors, not a loop
//!
//! A task-shaped driver's entry parks forever; a host that owns its
//! event loop (srv-input parks on its service doorbell) cannot call
//! a door that never returns. So the cadence is the host's:
//! `start` once, then one `irq` per delivered line (the host binds
//! the line and acks it — the plugin never sees the IRQ cap),
//! `poll` when there is no line (the 100 ms discipline the stand
//! runs on today), and `stop` on teardown.
//!
//! # The authority split
//!
//! The host holds every cap and hands the plugin **words**: the
//! mapped register file (the BAR decode stays host-side — the
//! birthright's), the pool and the device grant (virtqueue DMA), its
//! own AS handle (the plugin maps DMA windows at the libdrv window
//! convention), and the source ring's VA. The plugin writes events
//! into the ring exactly like a task-shaped source — the same
//! 32-byte [`Event`](crate::Event) records, the same geometry
//! (D5/D6) — so the server's hot path (`drain_source`) cannot tell
//! the shapes apart. Nothing here mints: a plugin inside srv-input
//! holds no group cap (that never left the root lineage), and an
//! application's plugin has no device words at all — the pure-logic
//! sources (a keymap, a test injector) need none.
//!
//! # The v1 seams (named, fail-closed)
//!
//! * **`.so` baking** — a real cdylib artifact (`no_std`,
//!   `panic = "abort"`, the descriptor as the one exported data
//!   symbol, the manifest's sha256 pin) is the toolchain round's;
//!   today a source plugin links in-process behind the host's
//!   seam, exactly the discipline drvplugabi v1 runs on.
//! * **the handoff** — srv-dev still claims the device; the
//!   `shape="library"` manifest routes the birthrights to the class
//!   server (a `DEVICE_HANDOFF` word in devabi) instead of spawning
//!   a task. Design round, not code yet.
//!
//! # Example
//!
//! ```
//! use inputabi::plugin::*;
//!
//! # unsafe extern "sysv64" fn probe(_: &SourceProbeCtx) -> u64 { SOURCE_PROBE_OK }
//! # unsafe extern "sysv64" fn start(_: &SourceStartCtx) -> u64 { SOURCE_START_OK }
//! # unsafe extern "sysv64" fn irq() -> u64 { 0 }
//! # unsafe extern "sysv64" fn poll() -> u64 { 0 }
//! # unsafe extern "sysv64" fn stop() {}
//! let d = SourcePluginDescriptor {
//!     magic: SOURCE_MAGIC,
//!     abi: SOURCE_ABI_VERSION,
//!     kind: SOURCE_KIND_EVENT,
//!     probe,
//!     start,
//!     irq,
//!     poll,
//!     stop,
//! };
//! assert!(d.valid(Some(SOURCE_KIND_EVENT)));
//! assert!(!d.valid(Some(0)), "the kind check is a check");
//! ```

/// The one symbol every source plugin exports: a
/// `SourcePluginDescriptor`'s storage (the dlsym answer is its
/// address — the same discipline as drvplugabi's `mimoza_plugin`).
pub const SOURCE_SYMBOL: &str = "mimoza_input_source";

/// The descriptor's magic: `"MIMINPT1"`.
pub const SOURCE_MAGIC: u64 = u64::from_le_bytes(*b"MIMINPT1");

/// The ABI this descriptor speaks (bumped on incompatible
/// descriptor changes; a host refuses a mismatched plugin, never
/// guesses).
pub const SOURCE_ABI_VERSION: u32 = 1;

/// The plugin kinds v1 knows.
pub const SOURCE_KIND_NONE: u32 = 0;
/// An event source over a ring — v1's only kind (the virtio-input
/// shape).
pub const SOURCE_KIND_EVENT: u32 = 1;

/// `probe`'s verdicts.
pub const SOURCE_PROBE_OK: u64 = 0;
/// Not this plugin's device — the host tries the next candidate.
pub const SOURCE_PROBE_REFUSE: u64 = 1;

/// `start`'s verdicts.
pub const SOURCE_START_OK: u64 = 0;
/// The plugin cannot bring the device up on the handed words.
pub const SOURCE_START_REFUSE: u64 = 1;

/// The descriptor: magic, version, kind, and the host's cadence's
/// five doors.
///
/// `repr(C)`, 56 bytes — the host reads it straight out of the
/// plugin's mapped data page (the `dlsym` answer is its address),
/// exactly the way libdrv's plugin host reads `mimoza_plugin`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SourcePluginDescriptor {
    /// [`SOURCE_MAGIC`] — a wrong word is a refusal, not a guess.
    pub magic: u64,
    /// [`SOURCE_ABI_VERSION`].
    pub abi: u32,
    /// `SOURCE_KIND_*`.
    pub kind: u32,
    /// The is-this-mine witness: the register file the host already
    /// mapped, the match it made. [`SOURCE_PROBE_*`] back. Callable
    /// any number of times (candidate probing against several
    /// devices).
    pub probe: unsafe extern "sysv64" fn(&SourceProbeCtx) -> u64,
    /// The bring-up: initialize the device on the handed words and
    /// return [`SOURCE_START_OK`] — from here the plugin may write
    /// records into the handed ring. Exactly once per instance.
    pub start: unsafe extern "sysv64" fn(&SourceStartCtx) -> u64,
    /// One delivered line's worth of service: drain the device, append
    /// records. The host binds the line and acks it after the door
    /// returns — the plugin never touches interrupts. Returns how
    /// many records were appended (0 — nothing pending).
    pub irq: unsafe extern "sysv64" fn() -> u64,
    /// The no-line servicing: the same drain as `irq`, for hosts
    /// without a bound line (the polling fallback). Returns how
    /// many records were appended.
    pub poll: unsafe extern "sysv64" fn() -> u64,
    /// The teardown: quiesce the device (the manifest's `<quiesce>`
    /// equivalent, in code). No door is called after it.
    pub stop: unsafe extern "sysv64" fn(),
}

impl SourcePluginDescriptor {
    /// The word checks a host performs before any call: the magic,
    /// the ABI, and (optionally) the kind.
    pub fn valid(&self, kind: Option<u32>) -> bool {
        self.magic == SOURCE_MAGIC
            && self.abi == SOURCE_ABI_VERSION
            && kind.is_none_or(|k| self.kind == k)
    }
}

/// What the host hands `probe` — the register file it already mapped
/// (the BAR decode is host-side — the birthright's), the line the
/// manifest baked, and the match that picked this candidate (the
/// same witness ctx drvplugabi's plugin sees).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SourceProbeCtx {
    /// The mapped register file's base (RW, in the host's space).
    pub regs_base: u64,
    /// The register file's length.
    pub regs_len: u64,
    /// The manifest's IRQ line (the routing, not the cap — probe
    /// never touches interrupts).
    pub irq: u64,
    /// The PCI match the host made: `vendor << 16 | device`.
    pub match_id: u64,
    /// The PCI match the host made: `class << 16 | subclass << 8 |
    /// prog_if`.
    pub match_class: u64,
}

/// What the host hands `start`: the register file, the source ring,
/// and the DMA words — every word of authority the plugin ever sees.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SourceStartCtx {
    /// The mapped register file's base (RW, in the host's space).
    pub regs_base: u64,
    /// The register file's length.
    pub regs_len: u64,
    /// The source ring's VA — an order-4 `nomad::ring::EventFrame`
    /// the host mapped for this plugin, the same geometry (D5/D6)
    /// the task-shaped sources write. Records land as bytes,
    /// 32-aligned; `FRAME_END` closes a device report.
    pub ring_va: u64,
    /// The frame pool cap word — the virtqueue memory's draws bill
    /// here.
    pub pool_cap: u64,
    /// The device grant word (the `device_register`/`dma_attach`
    /// plane — IOVAs are the kernel's assignment).
    pub device_cap: u64,
    /// The host's AS handle — the plugin maps its DMA windows at
    /// the libdrv window convention.
    pub as_cap: u64,
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use super::*;

    // The doors' observables — the host's view of a plugin.
    static RING_SEEN: AtomicU64 = AtomicU64::new(0);
    static POOL_SEEN: AtomicU64 = AtomicU64::new(0);
    static DEVICE_SEEN: AtomicU64 = AtomicU64::new(0);
    static AS_SEEN: AtomicU64 = AtomicU64::new(0);
    static STOPPED: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "sysv64" fn probe(ctx: &SourceProbeCtx) -> u64 {
        // The witness: the register file's first word against the
        // match the host made.
        // SAFETY: the register file is the test's plain data, and the
        // read stays inside the handed length.
        let first = unsafe { core::ptr::read_unaligned(ctx.regs_base as *const u64) };
        if first == ctx.match_id {
            SOURCE_PROBE_OK
        } else {
            SOURCE_PROBE_REFUSE
        }
    }

    unsafe extern "sysv64" fn start(ctx: &SourceStartCtx) -> u64 {
        RING_SEEN.store(ctx.ring_va, Ordering::SeqCst);
        POOL_SEEN.store(ctx.pool_cap, Ordering::SeqCst);
        DEVICE_SEEN.store(ctx.device_cap, Ordering::SeqCst);
        AS_SEEN.store(ctx.as_cap, Ordering::SeqCst);
        SOURCE_START_OK
    }

    unsafe extern "sysv64" fn irq() -> u64 {
        3
    }

    unsafe extern "sysv64" fn poll() -> u64 {
        1
    }

    unsafe extern "sysv64" fn stop() {
        STOPPED.fetch_add(1, Ordering::SeqCst);
    }

    fn plugin() -> SourcePluginDescriptor {
        SourcePluginDescriptor {
            magic: SOURCE_MAGIC,
            abi: SOURCE_ABI_VERSION,
            kind: SOURCE_KIND_EVENT,
            probe,
            start,
            irq,
            poll,
            stop,
        }
    }

    #[test]
    fn the_constants_are_the_contract() {
        assert_eq!(SOURCE_SYMBOL, "mimoza_input_source");
        assert_eq!(SOURCE_MAGIC, u64::from_le_bytes(*b"MIMINPT1"));
        assert_eq!(SOURCE_ABI_VERSION, 1);
        assert_eq!(SOURCE_KIND_NONE, 0);
        assert_eq!(SOURCE_KIND_EVENT, 1);
        assert_eq!(SOURCE_PROBE_OK, 0);
        assert_eq!(SOURCE_PROBE_REFUSE, 1);
        assert_eq!(SOURCE_START_OK, 0);
        assert_eq!(SOURCE_START_REFUSE, 1);
    }

    #[test]
    fn the_descriptor_is_stable_and_validates() {
        // The layout the toolchain round will bake: the descriptor
        // 56 bytes (8+4+4+5×8), the contexts 40 and 48 — pinned so a
        // drift is a test failure, not a silent ABI break.
        assert_eq!(core::mem::size_of::<SourcePluginDescriptor>(), 56);
        assert_eq!(core::mem::align_of::<SourcePluginDescriptor>(), 8);
        assert_eq!(core::mem::size_of::<SourceProbeCtx>(), 40);
        assert_eq!(core::mem::size_of::<SourceStartCtx>(), 48);

        let d = plugin();
        assert!(d.valid(Some(SOURCE_KIND_EVENT)));
        assert!(!d.valid(Some(0)), "the kind check is a check");
        // A wrong magic or a foreign ABI refuses.
        let mut bad = d;
        bad.magic = 0;
        assert!(!bad.valid(None));
        bad = d;
        bad.abi = SOURCE_ABI_VERSION + 1;
        assert!(!bad.valid(None));
    }

    #[test]
    fn the_doors_call_the_hosts_cadence() {
        let d = plugin();
        // The witness: a register file whose first word matches, and
        // one that does not.
        let mut regs = [0u8; 16];
        regs[0..8].copy_from_slice(&0x1af4_1052u64.to_le_bytes());
        let ctx = SourceProbeCtx {
            regs_base: regs.as_ptr() as u64,
            regs_len: regs.len() as u64,
            irq: 11,
            match_id: 0x1af4_1052,
            match_class: 0x0090_00,
        };
        // SAFETY: the doors are this test module's own total
        // functions; the ctx is plain local data.
        assert_eq!(unsafe { (d.probe)(&ctx) }, SOURCE_PROBE_OK);
        let mut wrong = ctx;
        wrong.match_id = 0xdead_beef;
        assert_eq!(unsafe { (d.probe)(&wrong) }, SOURCE_PROBE_REFUSE);

        // The bring-up: every handed word reaches the door.
        let sctx = SourceStartCtx {
            regs_base: regs.as_ptr() as u64,
            regs_len: regs.len() as u64,
            ring_va: 0x6000_0000_0000,
            pool_cap: 0x42,
            device_cap: 0x43,
            as_cap: 0x44,
        };
        // SAFETY: as above.
        assert_eq!(unsafe { (d.start)(&sctx) }, SOURCE_START_OK);
        assert_eq!(RING_SEEN.load(Ordering::SeqCst), 0x6000_0000_0000);
        assert_eq!(POOL_SEEN.load(Ordering::SeqCst), 0x42);
        assert_eq!(DEVICE_SEEN.load(Ordering::SeqCst), 0x43);
        assert_eq!(AS_SEEN.load(Ordering::SeqCst), 0x44);

        // The host's cadence: one irq door per delivered line, poll
        // without one, stop on teardown.
        // SAFETY: as above.
        assert_eq!(unsafe { (d.irq)() }, 3);
        // SAFETY: as above.
        assert_eq!(unsafe { (d.poll)() }, 1);
        // SAFETY: as above.
        unsafe { (d.stop)() };
        assert_eq!(STOPPED.load(Ordering::SeqCst), 1);
    }
}
