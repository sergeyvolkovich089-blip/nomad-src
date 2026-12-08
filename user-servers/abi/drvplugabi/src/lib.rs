//! DRVPLUG_ABI — the driver-plugin descriptor (docs/drivers.md §7a): the
//! contract a driver `.so` exports so a **plugin host** can dlopen it
//! (libshared's `Shared*` API), probe the handed hardware, and run its
//! serve loop — the driver-as-task shape re-spelled as a shared object,
//! the same register models and the same runtime loop.
//!
//! ## The shape
//!
//! A plugin exports **one data symbol**, [`PLUGIN_SYMBOL`] (`"mimoza_plugin"`),
//! whose storage is a [`PluginDescriptor`] — magic, ABI version, kind,
//! and two entry points. The host dlopens, `dlsym`s the symbol, reads
//! the descriptor out of the mapped page (an ordinary raw read in the
//! host's own space — §3.1 held by construction), validates
//! magic/version/kind, and calls:
//!
//! * [`PluginDescriptor::probe`] — the *is-this-mine* witness over the
//!   mapped register file the host already decoded and mapped (the
//!   BAR dance stays host-side: birthright authority is the host's).
//! * [`PluginDescriptor::entry`] — the serve loop (GIO-stream over the
//!   runtime's `drv::serve`): the plugin parks on the handed endpoint,
//!   answers CALLs, services the IRQ branch, `SYS_IRQ_ACK`s — an
//!   ordinary driver, resident in another task's space.
//!
//! ```text
//! host (birthright: device cap, BAR frames, IRQ, pool, endpoint)
//!   │ dlopen("/drv/serial.so")            libshared SharedEnv
//!   │ dlsym("mimoza_plugin")              the descriptor's address
//!   │ probe(&ProbeCtx{regs…})             the plugin's witness
//!   │ entry(&EntryCtx{regs, caps…})       the loop, in-process
//! ```
//!
//! ## Why a descriptor and not a vtable of ops
//!
//! The plugin's *code* is the driver; the host needs exactly two doors
//! into it (prove and run). Everything else — the CharDev surface, the
//! ring, the probe's state machine — stays inside the plugin, behind
//! the descriptor's two pointers. A richer ops table would only tempt
//! the host into driving the device itself (the UDI region's lesson:
//! the metalanguage belongs to the driver).
//!
//! ## The v1 seams (named, fail-closed)
//!
//! * **`.so` baking** — a real toolchain artifact (cdylib, `-C
//!   prefer-dynamic` against the host's export table) is the
//!   loader/toolchain round's; today's plugins are the descriptor plus
//!   host-spliced fixtures, exactly like libshared's own tests.
//! * **Crash isolation** — a plugin shares its host's fate (one task,
//!   one keeper). The driver-as-task shape (SRV.Dev's spawn pipeline)
//!   stays the isolation answer; the plugin plane is for hosts that
//!   choose sharing (a bootstrap, a test rig, an
//!   many-small-drivers-one-task policy).
//! * **The birthright** — the host holds the caps and hands them as
//!   words; the plugin never discovers authority itself.

#![no_std]

/// The one symbol every plugin exports: a `PluginDescriptor`'s storage.
pub const PLUGIN_SYMBOL: &str = "mimoza_plugin";

/// The descriptor's magic: `"MIMPLUG1"`.
pub const PLUGIN_MAGIC: u64 = u64::from_le_bytes(*b"MIMPLUG1");

/// The ABI this crate speaks (bumped on incompatible descriptor
/// changes; a host refuses a mismatched plugin, never guesses).
pub const PLUGIN_ABI_VERSION: u32 = 1;

/// The plugin kinds v1 knows (the manifest's `kind`s, reduced to what
/// a plugin host drives).
pub const PLUGIN_KIND_NONE: u32 = 0;
/// A character-stream device (the GIO-stream surface, `drv::chardev`).
pub const PLUGIN_KIND_CHAR: u32 = 1;

/// Probe's verdicts.
pub const PLUGIN_PROBE_OK: u64 = 0;
/// Not this plugin's device — the host tries the next candidate.
pub const PLUGIN_PROBE_REFUSE: u64 = 1;

/// The descriptor: magic, version, kind, and the two doors.
///
/// `repr(C)`, 32 bytes — the host reads it straight out of the
/// plugin's mapped data page (the `dlsym` answer is its address).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PluginDescriptor {
    /// [`PLUGIN_MAGIC`] — a wrong word is a refusal, not a guess.
    pub magic: u64,
    /// [`PLUGIN_ABI_VERSION`].
    pub abi: u32,
    /// `PLUGIN_KIND_*`.
    pub kind: u32,
    /// The is-this-mine witness: the mapped register file, the IRQ
    /// line, the match the host made. [`PLUGIN_PROBE_*`] back.
    pub probe: unsafe extern "sysv64" fn(&ProbeCtx) -> u64,
    /// The serve loop: the register file, the birthright caps. Returns
    /// the loop's raw exit word (the supervisor's cue).
    pub entry: unsafe extern "sysv64" fn(&EntryCtx) -> u64,
}

impl PluginDescriptor {
    /// The word checks a host performs before any call: the magic, the
    /// ABI, and (optionally) the kind.
    pub fn valid(&self, kind: Option<u32>) -> bool {
        self.magic == PLUGIN_MAGIC
            && self.abi == PLUGIN_ABI_VERSION
            && kind.is_none_or(|k| self.kind == k)
    }
}

/// What the host hands `probe`: the register file it already mapped
/// (the BAR decode is host-side — the birthright's), the line the
/// manifest baked, and the match that picked this candidate.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProbeCtx {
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

/// What the host hands `entry`: the register file and the birthright
/// caps, as words — the plugin drives the funnel with them and never
/// discovers authority itself.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EntryCtx {
    /// The mapped register file's base (RW).
    pub regs_base: u64,
    /// The register file's length.
    pub regs_len: u64,
    /// The service endpoint cap (the loop parks here).
    pub ep_cap: u64,
    /// The IRQ line's cap (bind + ack).
    pub irq_cap: u64,
    /// The pool cap (the frame resolver's draws bill here).
    pub pool_cap: u64,
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::prelude::rust_2024::*;

    unsafe extern "sysv64" fn probe(_ctx: &ProbeCtx) -> u64 {
        PLUGIN_PROBE_OK
    }
    unsafe extern "sysv64" fn entry(_ctx: &EntryCtx) -> u64 {
        0
    }

    #[test]
    fn the_constants_are_the_contract() {
        assert_eq!(PLUGIN_SYMBOL, "mimoza_plugin");
        assert_eq!(PLUGIN_MAGIC, u64::from_le_bytes(*b"MIMPLUG1"));
        assert_eq!(PLUGIN_ABI_VERSION, 1);
        assert_eq!(PLUGIN_KIND_CHAR, 1);
        assert_eq!(PLUGIN_PROBE_OK, 0);
        assert_eq!(PLUGIN_PROBE_REFUSE, 1);
    }

    #[test]
    fn the_descriptor_is_stable_and_validates() {
        // The layout the toolchain round will bake: 32 bytes (8+4+4+8+8),
        // the pointer fields at 8-alignment — pinned here so a drift is
        // a test failure, not a silent ABI break.
        assert_eq!(core::mem::size_of::<PluginDescriptor>(), 32);
        assert_eq!(core::mem::size_of::<ProbeCtx>(), 40);
        assert_eq!(core::mem::size_of::<EntryCtx>(), 40);

        let d = PluginDescriptor {
            magic: PLUGIN_MAGIC,
            abi: PLUGIN_ABI_VERSION,
            kind: PLUGIN_KIND_CHAR,
            probe,
            entry,
        };
        assert!(d.valid(Some(PLUGIN_KIND_CHAR)));
        assert!(!d.valid(Some(PLUGIN_KIND_NONE)), "the kind check is a check");
        // A wrong magic or a foreign ABI refuses.
        let mut bad = d;
        bad.magic = 0;
        assert!(!bad.valid(None));
        bad = d;
        bad.abi = PLUGIN_ABI_VERSION + 1;
        assert!(!bad.valid(None));
    }

    #[test]
    fn the_doors_call() {
        // The two doors, called exactly as a host would.
        let d = PluginDescriptor {
            magic: PLUGIN_MAGIC,
            abi: PLUGIN_ABI_VERSION,
            kind: PLUGIN_KIND_CHAR,
            probe,
            entry,
        };
        let ctx = ProbeCtx {
            regs_base: 0x1000,
            regs_len: 0x100,
            irq: 4,
            match_id: 0x1415_c158,
            match_class: 0x0700_02,
        };
        // SAFETY: the ctx is a plain local; the door is total.
        assert_eq!(unsafe { (d.probe)(&ctx) }, PLUGIN_PROBE_OK);
        let ectx = EntryCtx { regs_base: 0x1000, regs_len: 0x100, ep_cap: 1, irq_cap: 2, pool_cap: 3 };
        // SAFETY: as above.
        assert_eq!(unsafe { (d.entry)(&ectx) }, 0);
    }
}
