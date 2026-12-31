//! The video BIOS capture (ROADMAP 7.16): a display adapter's option
//! ROM, copied once at boot into a RAM frame the manager keeps and
//! grants (read-only) to the function's driver as `ROLE_VBIOS`.
//!
//! Why at boot, once: the ROM decoder shares address decode with the
//! function's BARs (on a GPU the boot framebuffer lives in one of
//! them), so the window in which it is enabled must be short and must
//! happen while no driver runs. After a driver has reprogrammed the
//! card the ROM no longer reads back the original image — the RAM copy
//! is the only trustworthy one, so respawns re-grant it and never
//! re-read the card.
//!
//! This module is the decidable half: which functions qualify, the
//! config-space sequence (probe, memory decode on, ROM decode on, copy,
//! ROM decode off, command restored) and the image check. The copy
//! itself (claim, map, allocate, volatile reads) is the composition
//! root's, handed in as a closure.

use ::pci::rom::{self, RomBar};
use ::pci::{ConfigWindow, FunctionInfo};

/// How much of the ROM is read to find the image's own length: the
/// PCI data structure sits in the first page of every real ROM.
pub const HEADER_BYTES: usize = 4096;
/// The longest image kept (real GPUs: 64 KiB..512 KiB legacy images).
pub const VBIOS_MAX: usize = 1 << 20;
/// The shortest image that can hold an ATOM header and tables.
pub const VBIOS_MIN: usize = 0x100;

const COMMAND: u16 = 4;
const COMMAND_MEMORY: u32 = 2;
/// PCI base class 0x03: display controllers.
const CLASS_DISPLAY: u32 = 0x03;

/// Whether the function is a display adapter whose ROM is worth
/// reading. Every other endpoint's option ROM stays untouched: reading
/// costs memory and some ROMs misbehave when enabled.
pub fn wants_vbios(info: &FunctionInfo) -> bool {
    info.is_endpoint() && info.class_code >> 16 == CLASS_DISPLAY
}

/// The first (legacy) image's length if `page` — the ROM's first
/// [`HEADER_BYTES`] — holds a plausible video BIOS of `info`'s vendor
/// that fits the ROM of `rom_size` bytes. AMD functions must also carry
/// the ATOM table signature (what `amdgpu` itself checks).
///
/// The PCIR *device* id is deliberately not compared: rebranded boards
/// carry the reference design's id in the image, and refusing them
/// would withhold a good BIOS.
pub fn image_len(page: &[u8], info: &FunctionInfo, rom_size: u64) -> Option<usize> {
    let mut first = None;
    rom::walk_images(page, |image| {
        if first.is_none() {
            first = Some(image);
        }
    })?;
    let image = first?;
    if image.offset != 0 || image.vendor != info.vendor {
        return None;
    }
    if info.vendor == 0x1002 && !rom::is_atombios(page) {
        return None;
    }
    let len = image.len;
    if !(VBIOS_MIN..=VBIOS_MAX).contains(&len) || len as u64 > rom_size {
        return None;
    }
    Some(len)
}

/// Runs `copy` with the function's ROM decoder on, and puts the
/// function back: ROM decode off, `COMMAND` restored (only its low
/// half is written — the upper half is RW1C status, never stored back).
/// `None` if the function has no assigned ROM; no register is left
/// changed in that case beyond the probe's own restore.
///
/// The function must be quiescent (boot, before any driver), and
/// `copy` must stay short: while the decoder is on, accesses to the
/// BAR it shares decode with can be misrouted.
pub fn with_rom_decoded<W: ConfigWindow + ?Sized, T>(
    window: &mut W,
    info: &FunctionInfo,
    copy: impl FnOnce(RomBar) -> Option<T>,
) -> Option<T> {
    let (b, d, f) = (info.bus, info.device, info.function);
    let bar = rom::expansion_rom(window, b, d, f)?;
    let command = window.read32(b, d, f, COMMAND) & 0xFFFF;
    window.write32(b, d, f, COMMAND, command | COMMAND_MEMORY);
    rom::rom_decode(window, b, d, f, true);
    let out = copy(bar);
    rom::rom_decode(window, b, d, f, false);
    window.write32(b, d, f, COMMAND, command);
    out
}

// ---------------------------------------------------------------------
// The VFCT source: the firmware's copy for adapters with no ROM
// ---------------------------------------------------------------------

/// Where Dev maps a fresh image frame while copying it in.
pub const VBIOS_STAGE_WINDOW: u64 = 0x0000_4502_0000_0000;
/// The largest VFCT srv-acpi may hand over (the table of a machine
/// with a few adapters is some hundred KiB).
pub const VFCT_MAX: usize = 1 << 20;

const ACPI_HDR: usize = 36;
const VFCT_FIXED: usize = ACPI_HDR + 16 + 4 + 4 + 16;
const IMG_HDR: usize = 28;

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// The VBIOS image of `info` in a VFCT table: only an image naming this
/// very function (bus, device, function, vendor, device id) that lies
/// whole inside the table, and passes the same plausibility check as a
/// ROM image (AMD: ATOM). `None` otherwise — another card's image is
/// never returned.
pub fn vfct_image<'a>(table: &'a [u8], info: &FunctionInfo) -> Option<&'a [u8]> {
    if table.len() < VFCT_FIXED || &table[..4] != b"VFCT" {
        return None;
    }
    let total = le32(&table[4..]) as usize;
    if total > table.len() || total < VFCT_FIXED {
        return None;
    }
    let mut at = le32(&table[ACPI_HDR + 16..]) as usize;
    if at < VFCT_FIXED {
        return None;
    }
    while at <= total && total - at >= IMG_HDR {
        let h = &table[at..];
        let n = le32(&h[24..]) as usize;
        if n > total - at - IMG_HDR {
            return None;
        }
        let same = le32(h) == info.bus as u32
            && le32(&h[4..]) == info.device as u32
            && le32(&h[8..]) == info.function as u32
            && u16::from_le_bytes([h[12], h[13]]) == info.vendor
            && u16::from_le_bytes([h[14], h[15]]) == info.device_id;
        if same && n != 0 {
            let image = &h[IMG_HDR..IMG_HDR + n];
            let header = &image[..image.len().min(HEADER_BYTES)];
            return image_len(header, info, n as u64).map(|_| image);
        }
        at += IMG_HDR + n;
    }
    None
}

/// The VFCT table srv-acpi handed over (a private copy), if any.
pub mod vfct_book {
    use alloc::vec::Vec;
    use spin::Mutex;

    static TABLE: Mutex<Option<Vec<u8>>> = Mutex::new(None);
    /// Serialises image staging (one window).
    pub(super) static STAGING: Mutex<()> = Mutex::new(());

    pub fn set(table: Vec<u8>) {
        *TABLE.lock() = Some(table);
    }

    pub(super) fn with<R>(f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        TABLE.lock().as_deref().map(f)
    }
}

/// Before a display adapter's driver spawns: when no image was captured
/// from its ROM (an APU's VBIOS is not on the card) and the firmware's
/// VFCT holds one for exactly this function, copies it into a fresh
/// frame and installs it in the book — the grant then finds it like any
/// captured image. Best effort: every failure leaves the book as it
/// was and the driver runs without a VBIOS.
pub fn stage_from_vfct<K: crate::transport::KernelSeam>(
    kernel: &mut K,
    proc: u64,
    pool: u64,
    window: u64,
    info: &FunctionInfo,
) -> bool {
    if !wants_vbios(info) {
        return false;
    }
    let _staging = vfct_book::STAGING.lock();
    let function = info.ecam_id() as u64;
    if crate::transport::vbios_book::has(function) {
        return false;
    }
    vfct_book::with(|table| {
        let image = vfct_image(table, info)?;
        let pages = image.len().div_ceil(4096) as u64;
        let order = pages.next_power_of_two().trailing_zeros() as u64;
        let span = 1u64 << order;
        let frame = kernel.pool_alloc(pool, order).ok()?;
        let rights = crate::transport::map_flags::READ | crate::transport::map_flags::WRITE;
        if kernel.map(proc, window, span, rights, frame).is_err() {
            kernel.cap_drop(frame);
            return None;
        }
        // SAFETY: the window maps `span` pages >= the image.
        unsafe { core::ptr::copy_nonoverlapping(image.as_ptr(), window as *mut u8, image.len()) };
        let _ = kernel.unmap(proc, window, span);
        crate::transport::vbios_book::install(function, frame, image.len() as u64);
        Some(true)
    })
    .flatten()
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use ::pci::access::REG_EXPANSION_ROM;
    use ::pci::rom::ROM_ADDRESS_MASK;
    use std::vec::Vec;

    struct Card {
        rom_word: u32,
        rom_size: u32,
        command: u32,
        trace: Vec<(u16, u32)>,
    }

    impl ConfigWindow for Card {
        fn read32(&self, _b: u8, _d: u8, _f: u8, off: u16) -> u32 {
            match off {
                0 => 0x67DF_1002,
                COMMAND => self.command,
                REG_EXPANSION_ROM => self.rom_word,
                _ => 0,
            }
        }
        fn write32(&mut self, _b: u8, _d: u8, _f: u8, off: u16, v: u32) {
            self.trace.push((off, v));
            match off {
                COMMAND => self.command = v & 0xFFFF,
                REG_EXPANSION_ROM => {
                    let writable = !(self.rom_size - 1) & ROM_ADDRESS_MASK | 1;
                    self.rom_word = v & writable;
                }
                _ => {}
            }
        }
    }

    fn gpu(vendor: u16) -> FunctionInfo {
        FunctionInfo {
            bus: 3,
            device: 0,
            function: 0,
            vendor,
            device_id: 0x67DF,
            class_code: 0x03_00_00,
            revision: 0,
            header_type: 0,
            multi_function: true,
        }
    }

    fn page(vendor: u16, blocks: u16, atom: bool) -> Vec<u8> {
        let mut v = std::vec![0u8; HEADER_BYTES];
        v[0] = 0x55;
        v[1] = 0xAA;
        v[0x18] = 0x80;
        v[0x80..0x84].copy_from_slice(b"PCIR");
        v[0x84..0x86].copy_from_slice(&vendor.to_le_bytes());
        v[0x86..0x88].copy_from_slice(&0xABCDu16.to_le_bytes());
        v[0x90..0x92].copy_from_slice(&blocks.to_le_bytes());
        v[0x95] = 0x80;
        if atom {
            v[0x48..0x4A].copy_from_slice(&0x0100u16.to_le_bytes());
            v[0x104..0x108].copy_from_slice(b"ATOM");
        }
        v
    }

    #[test]
    fn only_display_endpoints_qualify() {
        assert!(wants_vbios(&gpu(0x1002)));
        let nic = FunctionInfo { class_code: 0x02_00_00, ..gpu(0x8086) };
        assert!(!wants_vbios(&nic));
        let bridge = FunctionInfo { class_code: 0x06_04_00, header_type: 1, ..gpu(0x1002) };
        assert!(!wants_vbios(&bridge));
    }

    #[test]
    fn the_rom_is_decoded_only_around_the_copy_and_everything_is_restored() {
        let mut card = Card { rom_word: 0xFE00_0000, rom_size: 128 << 10, command: 0x0003, trace: Vec::new() };
        let mut seen = None;
        let out = with_rom_decoded(&mut card, &gpu(0x1002), |bar| {
            seen = Some(bar);
            Some(7u8)
        });
        assert_eq!(out, Some(7));
        assert_eq!(seen.map(|b| (b.base, b.size)), Some((0xFE00_0000, 128 << 10)));
        assert_eq!(card.rom_word, 0xFE00_0000, "ROM Enable back off, address kept");
        assert_eq!(card.command, 0x0003, "COMMAND restored");
        // The last two writes: decoder off, command back — nothing after.
        let n = card.trace.len();
        assert_eq!(card.trace[n - 2], (REG_EXPANSION_ROM, 0xFE00_0000));
        assert_eq!(card.trace[n - 1], (COMMAND, 0x0003));
    }


    #[test]
    fn a_function_without_an_assigned_rom_is_left_alone() {
        let mut card = Card { rom_word: 0, rom_size: 64 << 10, command: 0x0003, trace: Vec::new() };
        let out = with_rom_decoded::<_, ()>(&mut card, &gpu(0x1002), |_| panic!("no copy"));
        assert_eq!(out, None);
        assert!(card.trace.iter().all(|(off, _)| *off == REG_EXPANSION_ROM), "only the probe wrote");
        assert_eq!(card.command, 0x0003);
    }

    /// A VFCT carrying `(bus, dev, fn, vendor, device, image)` entries.
    fn vfct(entries: &[(u8, u8, u8, u16, u16, Vec<u8>)]) -> Vec<u8> {
        let mut t = std::vec![0u8; VFCT_FIXED];
        t[..4].copy_from_slice(b"VFCT");
        t[ACPI_HDR + 16..ACPI_HDR + 20].copy_from_slice(&(VFCT_FIXED as u32).to_le_bytes());
        for (bus, dev, f, ven, id, image) in entries {
            let mut h = std::vec![0u8; IMG_HDR];
            h[0] = *bus;
            h[4] = *dev;
            h[8] = *f;
            h[12..14].copy_from_slice(&ven.to_le_bytes());
            h[14..16].copy_from_slice(&id.to_le_bytes());
            h[24..28].copy_from_slice(&(image.len() as u32).to_le_bytes());
            t.extend_from_slice(&h);
            t.extend_from_slice(image);
        }
        let n = t.len() as u32;
        t[4..8].copy_from_slice(&n.to_le_bytes());
        t
    }

    fn apu(bus: u8) -> FunctionInfo {
        FunctionInfo { bus, device: 0, function: 0, device_id: 0x1638, ..gpu(0x1002) }
    }

    #[test]
    fn the_vfct_gives_an_image_only_to_its_own_function() {
        let mut a = page(0x1002, 2, true);
        a.truncate(1024);
        a[8] = 0xA1;
        let mut b = a.clone();
        b[8] = 0xB2;
        let table = vfct(&[(6, 0, 0, 0x1002, 0x1638, a.clone()), (7, 0, 0, 0x1002, 0x1638, b.clone())]);
        assert_eq!(vfct_image(&table, &apu(6)), Some(&a[..]));
        assert_eq!(vfct_image(&table, &apu(7)), Some(&b[..]));
        assert_eq!(vfct_image(&table, &apu(8)), None, "another slot");
        let other_id = FunctionInfo { device_id: 0x15D8, ..apu(6) };
        assert_eq!(vfct_image(&table, &other_id), None, "another chip");
        let other_vendor = FunctionInfo { vendor: 0x10DE, ..apu(6) };
        assert_eq!(vfct_image(&table, &other_vendor), None);
        // Runs past the table; not a VFCT; an implausible image.
        let mut cut = table.clone();
        let short = (cut.len() as u32 - 8).to_le_bytes();
        cut[4..8].copy_from_slice(&short);
        assert_eq!(vfct_image(&cut, &apu(7)), None);
        let mut sig = table.clone();
        sig[..4].copy_from_slice(b"SSDT");
        assert_eq!(vfct_image(&sig, &apu(6)), None);
        let junk = vfct(&[(6, 0, 0, 0x1002, 0x1638, std::vec![0xFF; 1024])]);
        assert_eq!(vfct_image(&junk, &apu(6)), None);
    }

    #[test]
    fn a_vfct_image_is_staged_once_into_the_book() {
        use crate::transport::fake::FakeKernel;
        let mut a = page(0x1002, 2, true);
        a.truncate(1024);
        a[8] = 0xA1;
        vfct_book::set(vfct(&[(6, 0, 0, 0x1002, 0x1638, a.clone())]));
        let window = std::vec![0u8; 4096].leak();
        let mut kernel = FakeKernel::new();
        let info = apu(6);
        assert!(stage_from_vfct(&mut kernel, 0x50, 0x888, window.as_ptr() as u64, &info));
        assert_eq!(&window[..1024], &a[..]);
        let kept = crate::transport::vbios_book::has(info.ecam_id() as u64);
        assert!(kept);
        // Already kept: nothing drawn again. A non-display function: skipped.
        let draws = kernel.calls.len();
        assert!(!stage_from_vfct(&mut kernel, 0x50, 0x888, window.as_ptr() as u64, &info));
        assert_eq!(kernel.calls.len(), draws);
        let nic = FunctionInfo { class_code: 0x02_00_00, ..apu(6) };
        assert!(!stage_from_vfct(&mut kernel, 0x50, 0x888, window.as_ptr() as u64, &nic));
    }

    #[test]
    fn the_image_check_reads_length_vendor_and_atom() {
        let amd = gpu(0x1002);
        assert_eq!(image_len(&page(0x1002, 2, true), &amd, 128 << 10), Some(1024));
        assert_eq!(image_len(&page(0x1002, 2, false), &amd, 128 << 10), None, "AMD without ATOM");
        assert_eq!(image_len(&page(0x10DE, 2, true), &amd, 128 << 10), None, "another vendor's image");
        let other = gpu(0x1234);
        assert_eq!(image_len(&page(0x1234, 2, false), &other, 128 << 10), Some(1024), "ATOM is AMD's");
        assert_eq!(image_len(&page(0x1002, 2, true), &amd, 512), None, "longer than the ROM");
        assert_eq!(image_len(&page(0x1002, 0, true), &amd, 128 << 10), None, "a zero-length image");
        assert_eq!(image_len(&[0xFF; HEADER_BYTES], &amd, 128 << 10), None, "no ROM signature");
        let huge = page(0x1002, 4096, true); // 2 MiB
        assert_eq!(image_len(&huge, &amd, 16 << 20), None, "past VBIOS_MAX");
    }
}
