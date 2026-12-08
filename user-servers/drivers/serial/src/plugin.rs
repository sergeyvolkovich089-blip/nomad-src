//! The serial driver's plugin door (docs/drivers.md §7a): the same
//! register model and the same stream surface, spelled as a
//! `drvplugabi` descriptor — the driver-as-shared-object shape a
//! plugin host dlopens instead of a task SRV.Dev spawns.
//!
//! The two doors are the composition root's two phases (`main.rs`'s
//! bring-up chain), minus the birthright discovery — the HOST owns
//! that now:
//!
//! ```text
//! main.rs (the task shape)              plugin.rs (the shared-object shape)
//! ─────────────────────────────         ────────────────────────────────────
//! tranche parse + MEM_MAP               (the host's: it holds the birthright)
//! ECAM walk + register_bar_of           (the host's: the BAR decode + map)
//! probe / bring_up                      probe: the witnesses over the handed
//!                                       register file, bring_up on OK
//! ServerLoop + run                      entry: the honest stub — see the
//!                                       KERNEL GAP note on the door itself
//! ```
//!
//! The probe door is host-testable over a real (mmap'd) register
//! file — the model's own witnesses. The entry door is the one piece
//! the nomad port cannot spell yet: the old world's entry ran the
//! endpoint-park loop over the ctx's raw cap ids, and the port's
//! [`nomad::server::ServerLoop`] world is built on a boot tranche
//! (a doorbell/self-AS pair, conveyed session rings) the `EntryCtx`
//! shape predates. The door refuses — loudly, never a hang — until
//! the plugin-host round grows the ctx (PORT.md's gap table).
//!
//! The v1 seam (docs/drivers.md §7a): a real `.so` artifact — the
//! toolchain round's (cdylib against the host's export table); today
//! the descriptor is the contract, spliced-fixture-tested like
//! libshared's own objects.

use core::sync::atomic::{AtomicU64, Ordering};

use drvplugabi::{EntryCtx, PluginDescriptor, ProbeCtx};
use crate::uart::{MmioUart, Uart16550};

/// The house line's divisor (115200 baud from the 1.8432 MHz input —
/// `main.rs`'s own constant; the plugin brings the same line up).
const DIVISOR: u16 = 1;

/// The door counter: how many probes this plugin answered (the host
/// tests' observable; a real plugin keeps no such word).
static PROBES: AtomicU64 = AtomicU64::new(0);

/// The plugin's probe door: the 16550A's own witnesses (scratch, then
/// loopback — `Uart16550::probe`) over the register file the host
/// mapped. On success the line comes up (8N1, FIFO, the receive
/// interrupt armed) — the same bring-up the task shape does after its
/// own probe, so the host starts with a live device.
unsafe extern "sysv64" fn probe(ctx: &ProbeCtx) -> u64 {
    PROBES.fetch_add(1, Ordering::Relaxed);
    // SAFETY: the handed register file is mapped (the host's BAR
    // decode); the window covers `regs_len` and the 16550's registers
    // sit at `reg * stride` with stride 1 (the PCI MMIO card's).
    let mmio = unsafe { crate::mmio::Mmio::from_raw_parts(ctx.regs_base, ctx.regs_len) };
    let mut uart = Uart16550::new(MmioUart { mmio, stride: 1 });
    if !uart.probe() {
        return drvplugabi::PLUGIN_PROBE_REFUSE;
    }
    uart.bring_up(DIVISOR);
    drvplugabi::PLUGIN_PROBE_OK
}

/// The plugin's entry door.
///
/// KERNEL GAP (PORT.md, the plugin round): the nomad port's serve
/// loop ([`nomad::server::ServerLoop`], driven by
/// [`crate::shim::run`]) speaks the boot-tranche world — a conveyed
/// doorbell + self-AS pair, session rings, the cap train — and the
/// `EntryCtx` this door receives predates it: raw cap ids (endpoint,
/// irq, pool) with no doorbell, no AS handle, no tranche page. The
/// old loop (`drv::serve::run`, the endpoint-park shape) is gone with
/// the old kernel, and nothing honest can be driven from the ctx as
/// it stands. The door refuses on every world — the named refusal
/// word, never a hang — until the plugin-host round grows the ctx
/// (PORT.md's gap table owns the ask).
unsafe extern "sysv64" fn entry(ctx: &EntryCtx) -> u64 {
    let _ = ctx;
    u64::MAX
}

/// The descriptor this driver exports: the one symbol a plugin host
/// reads (`mimoza_plugin`), the two doors above.
pub static PLUGIN: PluginDescriptor = PluginDescriptor {
    magic: drvplugabi::PLUGIN_MAGIC,
    abi: drvplugabi::PLUGIN_ABI_VERSION,
    kind: drvplugabi::PLUGIN_KIND_CHAR,
    probe,
    entry,
};

/// The door counter (the host tests' observable).
pub fn probes() -> u64 {
    PROBES.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::prelude::rust_2024::*;

    /// `PROBES` is process-global and the harness runs the two
    /// probe-door tests below on parallel threads: the refusal test's
    /// `before + 1` delta needs its twin's probe kept out of the
    /// window (an unsynchronized read made it flaky, not wrong).
    static PROBE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn the_descriptor_validates() {
        assert!(PLUGIN.valid(Some(drvplugabi::PLUGIN_KIND_CHAR)));
        assert_eq!(core::mem::size_of::<PluginDescriptor>(), 32);
    }

    /// The entry door is the honest stub (the KERNEL GAP note on the
    /// door itself): it refuses on every world — a host caller gets
    /// the refusal word, never a hang on caps that spell nothing in
    /// the nomad transport.
    #[test]
    fn the_entry_door_refuses_the_prenomad_ctx() {
        let ctx = EntryCtx { regs_base: 0x1000, regs_len: 8, ep_cap: 1, irq_cap: 2, pool_cap: 3 };
        // SAFETY: the door is total — the stub answers before any
        // register or cap is touched.
        assert_eq!(unsafe { (PLUGIN.entry)(&ctx) }, u64::MAX);
    }

    /// The probe door over a *real* mapped register file, exactly the
    /// way a plugin host calls it: plain RAM answers the scratch
    /// witness but never raises LSR's data-ready bit — the loopback
    /// witness refuses, the door says REFUSE, the host moves to the
    /// next candidate. (Deterministic: the model's own spin bound
    //  ends the loop.)
    #[test]
    #[cfg(all(any(unix, target_os = "linux"), target_arch = "x86_64"))]
    fn the_probe_door_refuses_plain_ram() {
        unsafe extern "C" {
            fn mmap(a: *mut u8, l: usize, p: i32, f: i32, fd: i32, o: i64) -> *mut u8;
            fn munmap(a: *mut u8, l: usize) -> i32;
        }
        let _guard = PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: one anonymous private RW page — the register file.
        unsafe {
            let page = mmap(core::ptr::null_mut(), 4096, 1 | 2, 0x02 | 0x20, -1, 0);
            assert!(!page.is_null());
            core::ptr::write_bytes(page, 0, 4096);
            let ctx = ProbeCtx {
                regs_base: page as u64,
                regs_len: 8,
                irq: 4,
                match_id: 0x1415_c158,
                match_class: 0x0700_02,
            };
            let before = probes();
            assert_eq!((PLUGIN.probe)(&ctx), drvplugabi::PLUGIN_PROBE_REFUSE);
            assert_eq!(probes(), before + 1, "the door ran once");
            munmap(page, 4096);
        }
    }

    /// The probe door's OK path: the same mapped page playing an
    /// "already-ready" 16550A — the data-ready bit pre-raisED makes
    /// the loopback witness's poll pass, and plain RAM's DATA cell
    /// holds the echoed byte. The door brings the line up and answers
    /// OK (bring_up's writes are harmless on RAM).
    #[test]
    #[cfg(all(any(unix, target_os = "linux"), target_arch = "x86_64"))]
    fn the_probe_door_okays_a_ready_16550() {
        unsafe extern "C" {
            fn mmap(a: *mut u8, l: usize, p: i32, f: i32, fd: i32, o: i64) -> *mut u8;
            fn munmap(a: *mut u8, l: usize) -> i32;
        }
        let _guard = PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: as the refusal test's twin.
        unsafe {
            let page = mmap(core::ptr::null_mut(), 4096, 1 | 2, 0x02 | 0x20, -1, 0);
            assert!(!page.is_null());
            core::ptr::write_bytes(page, 0, 4096);
            // LSR (offset 5) with the data-ready bit: the loopback
            // witness's poll sees it immediately; RBR (offset 0)
            // carries the byte the witness wrote (plain RAM).
            *page.add(5) = 0x01;
            let ctx = ProbeCtx {
                regs_base: page as u64,
                regs_len: 8,
                irq: 4,
                match_id: 0x1415_c158,
                match_class: 0x0700_02,
            };
            assert_eq!((PLUGIN.probe)(&ctx), drvplugabi::PLUGIN_PROBE_OK);
            munmap(page, 4096);
        }
    }
}
