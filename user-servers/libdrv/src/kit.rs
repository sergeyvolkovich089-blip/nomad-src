//! Birthright discovery — the devabi v3 contract, read off the boot
//! tranche (the port's answer to the old `SYS_CAP_ENUM` walk).
//!
//! The spawner (SRV.Dev, via the loader) mints a driver's endowment
//! and bakes one page describing every capability: the tranche (see
//! `nomad::tranche`) — the loader's semantic for *why* the child
//! holds this cap. The driver *discovers* its kit by role and badge:
//! resilient to grants being appended (the contract's own growth
//! rule), never assuming an order.
//!
//! | tranche role | cap |
//! |---|---|
//! | `ROLE_SELF_AS` | the driver's own AS cap (self-mappings) |
//! | `ROLE_DOORBELL` | the service doorbell (the receiver) |
//! | `ROLE_DEVICE` (badge = ECAM id, exactly one) | the device cap |
//! | `ROLE_IRQ` (badge = the GSI line) | an IRQ line cap |
//! | `ROLE_POOL` | the DMA pool (a drawing reference — nomad pools do not cut) |
//! | `ROLE_MMIO` (badge = phys base, aux = pages) | the windows: the config-space slice (v2, 4 KiB, the function's ECAM slot) **and** the BAR frames — the config window is picked by its slot, the register files by span |
//!
//! The geometry rides the birthright itself (the loader's own
//! bookkeeping — badge = the span's base, aux = its page count): the
//! old `SYS_FRAME_INFO` query has no nomad counterpart (PORT.md's
//! frame-geometry gap), so the tranche is the one source of truth.

use alloc::vec::Vec;

use nomad::tranche::{
    Entry, Tranche, ROLE_DEVICE, ROLE_DOORBELL, ROLE_IRQ, ROLE_MMIO, ROLE_POOL, ROLE_SELF_AS,
};

/// One IRQ line cap (the manifest's order is the birthright's order;
/// discovery's order is the tranche's — the line numbers ride along as
/// the badges).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqCap {
    pub cap: u64,
    pub line: u32,
}

/// The discovered device authority: the cap and the ECAM id it names
/// (the same word `DEV_CLAIM` took and `GRANT_DEVICE` granted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceCap {
    pub cap: u64,
    pub ecam_id: u64,
    /// The manifest's DMA address width (`<dma bits>`); `0`/64 — no
    /// limit. Pass it to `dma_attach_bits`.
    pub dma_bits: u8,
}

/// One device-memory frame grant — the config window in v2, the BAR
/// windows in v3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowCap {
    pub cap: u64,
    /// The span's physical base (the entry's badge — the loader's own
    /// word, the `window_covering` book's key).
    pub base: u64,
    /// The window's length in bytes (the entry's aux pages, page-
    /// rounded).
    pub len: u64,
}

/// The discovered endowment. Everything mandatory is present or
/// discovery fails — a driver that spawns without its whole
/// birthright is a spawn bug, and the entry exits (the supervisor's
/// failure counter turns three of those into a dead device).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kit {
    /// The driver's own AS cap (self-mappings — the window manager's
    /// authority).
    pub as_cap: u64,
    /// The service doorbell (the loop parks here).
    pub service_ep: u64,
    /// Exactly one device cap.
    pub device: DeviceCap,
    /// The IRQ line caps (manifest order; badge = the GSI line).
    pub irqs: Vec<IrqCap>,
    /// The DMA pool (a drawing reference — `MEM_ALLOC`'s source).
    pub pool: u64,
    /// The function's 4 KiB config-space window, when granted — the
    /// slot-named 4 KiB window (an ECAM-less spawner omits it; a
    /// driver that needs one refuses in its own probe).
    pub config: Option<WindowCap>,
    /// Every device-memory frame the driver holds — the config window
    /// and the BAR frames alike (discovery keeps them all; the
    /// register file is found by span, not by position).
    pub windows: Vec<WindowCap>,
    /// The function's captured video BIOS (`ROLE_VBIOS`), when the
    /// manager found one: a read-only RAM frame, the image's byte
    /// length. A display driver prefers it to reading the ROM itself.
    pub vbios: Option<VbiosCap>,
    /// The pool the driver's heap draws from — the manifest's own
    /// `<memory>` fund when it declared one, else the DMA pool again.
    pub heap_pool: u64,
    /// The driver package's staged firmware, declaration order
    /// (`ROLE_FIRMWARE`): read-only frames, one per file the manager
    /// found and verified against the manifest's pin. A file the
    /// package declares but the manager did not find is absent.
    pub firmware: Vec<FirmwareCap>,
}

/// One staged firmware file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareCap {
    /// The frame cap (`READ | MAP`).
    pub cap: u64,
    /// The file's length in bytes.
    pub len: u64,
    /// The file name's word (`devabi::dev_name_hash`).
    pub name_word: u64,
}

/// A display adapter's video BIOS: the manager's boot-time copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VbiosCap {
    /// The frame cap (`READ | MAP`).
    pub cap: u64,
    /// The image's length in bytes.
    pub len: u64,
}

impl Kit {
    /// The staged firmware file called `name`, if the manager granted it.
    pub fn firmware_named(&self, name: &str) -> Option<&FirmwareCap> {
        let word = devabi::dev_name_hash(name.as_bytes());
        self.firmware.iter().find(|f| f.name_word == word)
    }

    /// The window covering `[base, base + size)`, if the endowment
    /// holds one (the register file's authority — a driver maps its
    /// BAR through exactly this).
    pub fn window_covering(&self, base: u64, size: u64) -> Option<&WindowCap> {
        let end = base.checked_add(size)?;
        self.windows
            .iter()
            .find(|w| w.base <= base && base + size <= w.base.checked_add(w.len).unwrap_or(u64::MAX) && end <= w.base.checked_add(w.len).unwrap_or(u64::MAX))
    }

    /// Discovers the endowment off a parsed boot tranche. `None` — a
    /// mandatory authority is missing (see the table above; the
    /// config window is optional).
    pub fn discover(tranche: &Tranche<'_>) -> Option<Self> {
        let mut device = None;
        let mut config = None;
        let mut irqs = Vec::new();
        let mut windows: Vec<WindowCap> = Vec::new();

        for entry in tranche.entries() {
            match entry.kind {
                ROLE_DEVICE if device.is_none() => {
                    device = Some(DeviceCap { cap: entry.handle, ecam_id: entry.badge, dma_bits: entry.aux as u8 })
                }
                ROLE_IRQ => irqs.push(IrqCap { cap: entry.handle, line: entry.badge as u32 }),
                ROLE_MMIO => {
                    let pages = if entry.ecam_is_slice() { entry.ecam_pages() } else { entry.span() };
                    let window = WindowCap {
                        cap: entry.handle,
                        base: entry.badge,
                        len: pages.max(1) * 4096,
                    };
                    if entry.ecam_is_slice() {
                        config = Some(window);
                    }
                    windows.push(window);
                }
                _ => {}
            }
        }

        Some(Kit {
            as_cap: tranche.first(ROLE_SELF_AS)?.handle,
            service_ep: tranche.first(ROLE_DOORBELL)?.handle,
            device: device?,
            irqs,
            pool: tranche.dma_pool()?.handle,
            config: config.or_else(|| pick_config(&windows, device.as_ref().unwrap())),
            windows,
            heap_pool: tranche.heap_pool()?.handle,
            firmware: tranche
                .all(nomad::tranche::ROLE_FIRMWARE)
                .map(|e| FirmwareCap { cap: e.handle, len: e.badge, name_word: e.aux })
                .collect(),
            vbios: tranche
                .first(nomad::tranche::ROLE_VBIOS)
                .map(|e| VbiosCap { cap: e.handle, len: e.badge }),
        })
    }

    /// [`discover`](Self::discover) over a raw tranche page (`arg0`'s
    /// slice — the composition root's one-step form).
    pub fn discover_page(page: &[u8]) -> Option<Self> {
        let tranche = Tranche::parse(page)?;
        Self::discover(&tranche)
    }
}

/// Picks the config window among the device-memory frames: the 4
/// KiB window whose base names *this* function's ECAM slot (the
/// 256 MiB-rooted decode of [`devabi::ecam_function_slot`] — the
/// length pins it: the config grant is exactly one function slice);
/// a single window is taken on faith (a v2-only endowment); several
/// non-matching windows and no match — `None` (the BAR frames are
/// told apart by span, never by slot).
fn pick_config(windows: &[WindowCap], device: &DeviceCap) -> Option<WindowCap> {
    if windows.len() == 1 {
        return windows.first().copied();
    }
    let (bus, dev, function) = (
        ((device.ecam_id >> 8) & 0xFF) as u8,
        ((device.ecam_id >> 3) & 0x1F) as u8,
        (device.ecam_id & 0x7) as u8,
    );
    windows
        .iter()
        .find(|w| {
            w.len == devabi::ECAM_FUNCTION_LEN
                && devabi::ecam_function_slot(w.base) == Some((bus, dev, function))
        })
        .copied()
}

/// The tranche-encoding helper (the composition roots' and tests'
/// side of the birthright: one page, the entries in loader order).
pub fn encode_page(page: &mut [u8], entries: &[Entry]) -> Option<usize> {
    nomad::tranche::encode(page, entries)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;
    use nomad::tranche::Entry;

    /// The scripted endowment: tranche entries the encoder bakes in
    /// deliberately shuffled order (discovery must not care).
    fn full_page() -> Vec<u8> {
        let mut page = vec![0u8; 4096];
        let mut e = Vec::new();
        // The device cap (badge = ECAM id of 00:04.0).
        e.push(Entry {
            kind: ROLE_DEVICE,
            handle: 0x30,
            badge: devabi::ecam_id(0, 4, 0),
            aux: 0,
        });
        // The service doorbell.
        e.push(Entry { kind: ROLE_DOORBELL, handle: 0x31, badge: 0, aux: 0 });
        // Two IRQ lines (badge = the GSI).
        e.push(Entry { kind: ROLE_IRQ, handle: 0x33, badge: 4, aux: 0 });
        e.push(Entry { kind: ROLE_IRQ, handle: 0x34, badge: 5, aux: 0 });
        // The pool.
        e.push(Entry { kind: ROLE_POOL, handle: 0x35, badge: 0, aux: 0 });
        // The own AS cap.
        e.push(Entry { kind: ROLE_SELF_AS, handle: 0x36, badge: 0, aux: 0 });
        // The config window: a device-memory span whose base is
        // 00:04.0's slot of a 256 MiB-rooted ECAM, with a separate BAR.
        let base = 0xB000_0000 + (4 << 15);
        e.push(Entry { kind: ROLE_MMIO, handle: 0x39, badge: 0xC000_0000, aux: 2 });
        e.push(Entry {
            kind: ROLE_MMIO,
            handle: 0x37,
            badge: base,
            aux: nomad::tranche::ecam_aux(1, 0, devabi::ecam_id(0, 4, 0) as u16)
                | nomad::tranche::ECAM_SLICE_BIT,
        });
        // A RAM module window (ROLE_MODULE — not a device window).
        e.push(Entry { kind: nomad::tranche::ROLE_MODULE, handle: 0x38, badge: 0x2000_0000, aux: 1 });
        encode_page(&mut page, &e).expect("the tranche fits");
        page
    }

    #[test]
    fn a_full_endowment_discovers_piece_by_piece() {
        let page = full_page();
        let kit = Kit::discover_page(&page).expect("the endowment is complete");
        assert_eq!(kit.as_cap, 0x36);
        assert_eq!(kit.service_ep, 0x31);
        assert_eq!(
            kit.device,
            DeviceCap { cap: 0x30, ecam_id: devabi::ecam_id(0, 4, 0), dma_bits: 0 }
        );
        assert_eq!(
            kit.irqs,
            vec![
                IrqCap { cap: 0x33, line: 4 },
                IrqCap { cap: 0x34, line: 5 }
            ]
        );
        assert_eq!(kit.pool, 0x35);
        assert_eq!(
            kit.config,
            Some(WindowCap { cap: 0x37, base: 0xB000_0000 + (4 << 15), len: 4096 }),
            "the ECAM slice has exactly one page even with its BDF encoded"
        );
        assert_eq!(kit.windows.len(), 2);
    }

    #[test]
    fn firmware_files_are_found_by_name() {
        let page = full_page();
        assert!(Kit::discover_page(&page).unwrap().firmware.is_empty());
        let mut with = Tranche::parse(&page).unwrap().entries().to_vec();
        for (i, name) in ["navi10_sos.bin", "navi10_ta.bin"].iter().enumerate() {
            with.push(Entry {
                kind: nomad::tranche::ROLE_FIRMWARE,
                handle: 0x50 + i as u64,
                badge: 0x1000 * (i as u64 + 1),
                aux: devabi::dev_name_hash(name.as_bytes()),
            });
        }
        let mut page = [0u8; 4096];
        encode_page(&mut page, &with).expect("fits");
        let kit = Kit::discover_page(&page).unwrap();
        assert_eq!(kit.firmware.len(), 2);
        assert_eq!(kit.firmware_named("navi10_ta.bin").map(|f| (f.cap, f.len)), Some((0x51, 0x2000)));
        assert!(kit.firmware_named("navi14_ta.bin").is_none());
    }

    #[test]
    fn the_video_bios_is_optional_and_carries_its_length() {
        let page = full_page();
        assert_eq!(Kit::discover_page(&page).unwrap().vbios, None);
        let mut with = Tranche::parse(&page).unwrap().entries().to_vec();
        with.push(Entry { kind: nomad::tranche::ROLE_VBIOS, handle: 0x3A, badge: 0xE000, aux: 15 });
        let mut page = [0u8; 4096];
        encode_page(&mut page, &with).expect("fits");
        assert_eq!(
            Kit::discover_page(&page).unwrap().vbios,
            Some(VbiosCap { cap: 0x3A, len: 0xE000 })
        );
    }

    #[test]
    fn the_missing_mandatory_authorities_each_fail_discovery() {
        // Drop each mandatory role in turn; discovery must refuse.
        for (role, handle) in
            [(ROLE_DEVICE, 0x30u64), (ROLE_DOORBELL, 0x31), (ROLE_POOL, 0x35), (ROLE_SELF_AS, 0x36)]
        {
            let mut page = vec![0u8; 4096];
            let mut e = Vec::new();
            for entry in [
                (ROLE_DEVICE, 0x30, devabi::ecam_id(0, 4, 0), 0u64),
                (ROLE_DOORBELL, 0x31, 0, 0),
                (ROLE_IRQ, 0x33, 4, 0),
                (ROLE_POOL, 0x35, 0, 0),
                (ROLE_SELF_AS, 0x36, 0, 0),
                (ROLE_MMIO, 0x37, 0xB000_0000 + (4 << 15), 1),
            ] {
                if entry.0 != role || entry.1 != handle {
                    e.push(Entry { kind: entry.0, handle: entry.1, badge: entry.2, aux: entry.3 });
                }
            }
            encode_page(&mut page, &e).unwrap();
            assert!(
                Kit::discover_page(&page).is_none(),
                "without role {role} (handle {handle:#x}) there is no kit"
            );
        }
    }

    #[test]
    fn the_config_window_is_optional() {
        // Re-bake without the ROLE_MMIO config entry.
        let page = {
            let mut p = vec![0u8; 4096];
            let e = vec![
                Entry { kind: ROLE_DEVICE, handle: 0x30, badge: devabi::ecam_id(0, 4, 0), aux: 0 },
                Entry { kind: ROLE_DOORBELL, handle: 0x31, badge: 0, aux: 0 },
                Entry { kind: ROLE_IRQ, handle: 0x33, badge: 4, aux: 0 },
                Entry { kind: ROLE_POOL, handle: 0x35, badge: 0, aux: 0 },
                Entry { kind: ROLE_SELF_AS, handle: 0x36, badge: 0, aux: 0 },
            ];
            encode_page(&mut p, &e).unwrap();
            p
        };
        let kit = Kit::discover_page(&page).expect("still a complete kit");
        assert_eq!(kit.config, None, "an ECAM-less spawner granted none");
        assert!(kit.windows.is_empty(), "no device frames at all");
    }

    #[test]
    fn several_device_frames_disambiguate_by_the_ecam_slot() {
        let mut p = vec![0u8; 4096];
        let mut e = Vec::new();
        e.push(Entry { kind: ROLE_DEVICE, handle: 0x30, badge: devabi::ecam_id(0, 4, 0), aux: 0 });
        e.push(Entry { kind: ROLE_DOORBELL, handle: 0x31, badge: 0, aux: 0 });
        e.push(Entry { kind: ROLE_POOL, handle: 0x35, badge: 0, aux: 0 });
        e.push(Entry { kind: ROLE_SELF_AS, handle: 0x36, badge: 0, aux: 0 });
        e.push(Entry {
            kind: ROLE_MMIO,
            handle: 0x37,
            badge: 0xB000_0000 + (4 << 15),
            aux: 1,
        });
        // A second device-memory span: another function's window
        // (00:05.0's slot) — the BAR-frame shape.
        e.push(Entry {
            kind: ROLE_MMIO,
            handle: 0x39,
            badge: 0xB000_0000 + (5 << 15),
            aux: 1,
        });
        encode_page(&mut p, &e).unwrap();
        let kit = Kit::discover_page(&p).expect("discovery completes");
        assert_eq!(
            kit.config,
            Some(WindowCap { cap: 0x37, base: 0xB000_0000 + (4 << 15), len: 4096 }),
            "the slot-named window wins over the neighbour"
        );
    }

    #[test]
    fn the_window_covering_finds_the_register_file() {
        let mut p = vec![0u8; 4096];
        let mut e = Vec::new();
        e.push(Entry { kind: ROLE_DEVICE, handle: 0x30, badge: devabi::ecam_id(0, 4, 0), aux: 0 });
        e.push(Entry { kind: ROLE_DOORBELL, handle: 0x31, badge: 0, aux: 0 });
        e.push(Entry { kind: ROLE_POOL, handle: 0x35, badge: 0, aux: 0 });
        e.push(Entry { kind: ROLE_SELF_AS, handle: 0x36, badge: 0, aux: 0 });
        e.push(Entry { kind: ROLE_MMIO, handle: 0x37, badge: 0xB000_0000 + (4 << 15), aux: 1 });
        // A BAR-shaped span: 4 KiB of device memory at the register
        // file's base (the v3 grant).
        e.push(Entry { kind: ROLE_MMIO, handle: 0x40, badge: 0xF000_1000, aux: 1 });
        encode_page(&mut p, &e).unwrap();
        let kit = Kit::discover_page(&p).expect("the kit is complete");
        assert_eq!(kit.windows.len(), 2, "config + the BAR frame");

        // The span's window: exact.
        let w = kit.window_covering(0xF000_1000, 4096).expect("the BAR is covered");
        assert_eq!(w.cap, 0x40);
        // A span the window only partially covers: refused.
        assert!(kit.window_covering(0xF000_1000, 8192).is_none());
        assert!(kit.window_covering(0xF000_0000, 4096).is_none());
        // Overflow-safe.
        assert!(kit.window_covering(u64::MAX, 4096).is_none());
    }

    #[test]
    fn a_sub_page_bar_maps_its_whole_page_through_the_covering_frame() {
        // The loader's BAR spans are page-rounded: a 16-byte register
        // file mid-page is covered by the page's frame, and the span
        // check still passes for the BAR's exact extent.
        let mut p = vec![0u8; 4096];
        let e = vec![
            Entry { kind: ROLE_DEVICE, handle: 0x30, badge: devabi::ecam_id(0, 4, 0), aux: 0 },
            Entry { kind: ROLE_DOORBELL, handle: 0x31, badge: 0, aux: 0 },
            Entry { kind: ROLE_POOL, handle: 0x35, badge: 0, aux: 0 },
            Entry { kind: ROLE_SELF_AS, handle: 0x36, badge: 0, aux: 0 },
            Entry { kind: ROLE_MMIO, handle: 0x41, badge: 0xF000_1000, aux: 1 },
        ];
        encode_page(&mut p, &e).unwrap();
        let kit = Kit::discover_page(&p).expect("the kit is complete");
        assert!(kit.window_covering(0xF000_1010, 16).is_some());
        // The page beyond the BAR is covered too — the mapping
        // granularity is the page, the frame is the page's authority.
        assert!(kit.window_covering(0xF000_1FF0, 16).is_some());
    }

    #[test]
    fn a_bar_frame_never_steals_the_config_window() {
        // A BAR span at the very slot address but two pages wide: the
        // slot decode alone would match it, the length-pinned rule
        // keeps the true one-page config window.
        let mut p = vec![0u8; 4096];
        let slot = 0xB000_0000 + (4 << 15);
        let e = vec![
            Entry { kind: ROLE_DEVICE, handle: 0x30, badge: devabi::ecam_id(0, 4, 0), aux: 0 },
            Entry { kind: ROLE_DOORBELL, handle: 0x31, badge: 0, aux: 0 },
            Entry { kind: ROLE_POOL, handle: 0x35, badge: 0, aux: 0 },
            Entry { kind: ROLE_SELF_AS, handle: 0x36, badge: 0, aux: 0 },
            Entry { kind: ROLE_MMIO, handle: 0x37, badge: slot, aux: 1 },
            Entry { kind: ROLE_MMIO, handle: 0x42, badge: slot, aux: 2 },
        ];
        encode_page(&mut p, &e).unwrap();
        let kit = Kit::discover_page(&p).expect("discovery completes");
        assert_eq!(
            kit.config,
            Some(WindowCap { cap: 0x37, base: slot, len: 4096 }),
            "the 4 KiB slot-named window wins over the wider BAR frame"
        );
        // The wider frame is still a window — the register file by span.
        assert_eq!(kit.window_covering(slot + 4096, 4096).map(|w| w.cap), Some(0x42));
    }

    #[test]
    fn a_page_without_a_tranche_refuses() {
        // The fail-closed gate: no magic, no kit — never a guess.
        assert!(Kit::discover_page(&[0u8; 4096]).is_none());
    }
}
