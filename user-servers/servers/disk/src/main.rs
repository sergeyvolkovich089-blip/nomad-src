//! The IOServer.Disk composition root — the runnable server binary
//! (`--features boot`, target `x86_64-unknown-none`).
//!
//! Everything here is composition: the layers (GIO dispatcher, device
//! seam, virtio backend, frame resolver, run loop) live in the library;
//! this file only wires the birthright authority to them and runs the
//! loop. The binary follows the workspace convention — thin composition
//! over a tested library (the mirror of `arch/x86-boot` over the kernel).
//!
//! ## The birthright tranche (the port's boot protocol)
//!
//! The loader bakes the server's authority into one page (the boot
//! tranche, `nomad::tranche`) and passes its VA as `arg0` (the
//! `TASK_CTX_REGS` start arguments; `arg1` carries the self-AS handle):
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (windows, mappings) |
//! | `ROLE_DOORBELL` | the GIO service channel (the loop parks here) |
//! | `ROLE_POOL` | the DMA/heap pool (`MEM_ALLOC`) |
//! | `ROLE_MMIO[0]` | the function's ECAM config slice (loader order) |
//! | `ROLE_MMIO[1..]` | the device's BAR frames (badge = phys base) |
//!
//! The tranche's `ROLE_MMIO` order **is** the manifest's truth (config
//! window first, then BARs) — the old `pick_ecam` heuristics (positional
//! scans, span guessing) are gone: the loader says what each frame is,
//! the server believes it.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec::Vec;
use ioserver_disk::cache::BlockCache;
use ioserver_disk::frame::FrameResolverReal;
use ioserver_disk::server::Volume;
use ioserver_disk::virtio::{EcamConfigAccess, VirtioBlkDevice};
use ioserver_disk::shim::{DiskHandler, loop_exit};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::server::{Handler, ServerLoop};
use nomad::session::{ClientSession, SessionError};
use nomad::wire::MsgRegs;
use nomad::SysResult;

/// The heap: libmalloc (dlmalloc over `MEM_ANON`, 2026-12-08) — it
/// frees and reuses memory; the bump arena before it never freed, so a
/// long-lived server ran out after enough requests. Armed first thing
/// in `_start`, before any allocation.
#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

/// Fail-fast: a capability server has nothing to unwind into.
#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

/// One mapped device span (the ECAM slice or a BAR): the tranche's
/// `ROLE_MMIO` entry materialized.
struct MmioSpan {
    va: u64,
    /// The span's physical base (the tranche's badge word).
    phys: u64,
    pages: u64,
    frame: CapHandle,
}

/// The tranche's device authority, parsed and mapped.
struct DeviceAuthority {
    pool: CapHandle,
    as_cap: CapHandle,
    doorbell: CapHandle,
    device: Option<CapHandle>,
    ecam_fid: u16,
    ecam_slice: bool,
    media: Option<(CapHandle, CapHandle)>,
    /// `ROLE_MMIO` in loader order: [0] = the ECAM config slice.
    mmio: Vec<MmioSpan>,
}

/// Parses the birthright tranche (`arg0`'s page) and maps every device
/// span. Fail-closed: a missing role or a refused mapping is a boot
/// refusal, never a guess.
fn bring_up_tranche(tranche_va: usize) -> Option<DeviceAuthority> {
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let tranche = nomad::tranche::Tranche::parse(page)?;
    let as_cap = CapHandle(tranche.first(nomad::tranche::ROLE_SELF_AS)?.handle as usize);
    let pool = CapHandle(tranche.dma_pool()?.handle as usize);
    let doorbell = CapHandle(tranche.first(nomad::tranche::ROLE_DOORBELL)?.handle as usize);
    let device = tranche
        .first(nomad::tranche::ROLE_DEVICE)
        .map(|e| CapHandle(e.handle as usize));
    let media = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == fs::FS_MEDIA_BRAND)
        .zip(tranche.first(nomad::tranche::ROLE_DOOR_MINT))
        .map(|(fs, mint)| (CapHandle(fs.handle as usize), CapHandle(mint.handle as usize)));
    let first_mmio = tranche.first(nomad::tranche::ROLE_MMIO)?;
    let ecam_fid = first_mmio.ecam_function_id();
    let ecam_slice = first_mmio.ecam_is_slice();
    let mut mmio = Vec::new();
    let mut next_va = MMIO_BASE;
    for (index, entry) in tranche.all(nomad::tranche::ROLE_MMIO).enumerate() {
        let frame = CapHandle(entry.handle as usize);
        let pages = if index == 0 {
            entry.ecam_pages().max(1)
        } else {
            entry.span().max(1)
        };
        if let SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Ref,
            as_cap,
            CapKind::Ref,
            next_va as usize,
            Rights::READ.union(Rights::WRITE),
        ) {
            return None;
        }
        mmio.push(MmioSpan {
            va: next_va,
            phys: entry.badge,
            pages,
            frame,
        });
        next_va += pages * 0x1000;
    }
    Some(DeviceAuthority {
        pool,
        as_cap,
        doorbell,
        device,
        ecam_fid,
        ecam_slice,
        media,
        mmio,
    })
}

/// Fallback PCI slot when booted without `srv-dev` and with a full ECAM window.
const FALLBACK_DEVICE_FUNCTION: (u8, u8, u8) = (0, 5, 0);

/// The block cache's capacity, in whole blocks (512 B here): 256
/// blocks = 128 KiB of write-back cache.
const CACHE_BLOCKS: u64 = 256;
// Keep device mappings, client frames and ServerLoop's session windows disjoint.
const MMIO_BASE: u64 = 0x0000_0002_8000_0000;
const CLIENT_FRAME_BASE: u64 = 0x0000_0003_1000_0000;
const CLIENT_FRAME_CEILING: u64 = 0x0000_0003_2000_0000;
const MEDIA_RING_VA: usize = 0x0000_0002_7800_0000;
const MEDIA_NAME_VA: usize = MEDIA_RING_VA + 0x10000;

fn announce(
    auth: &DeviceAuthority,
    bdf: usize,
    server: &mut ServerLoop,
    handler: &mut impl Handler,
) -> Option<ClientSession> {
    let (fs_door, door_mint) = auth.media?;
    let mut session = ClientSession::connect_conveyed_with_progress(
        fs_door, CapKind::Ref, auth.pool, auth.as_cap, MEDIA_RING_VA,
        nomad::session::peer_progress(fs_door, CapKind::Ref),
    ).ok()?;
    if register(&mut session, auth, fs_door, door_mint, bdf, server, handler).is_some() {
        Some(session)
    } else {
        session.disconnect(auth.as_cap, CapKind::Ref);
        None
    }
}

fn register(
    session: &mut ClientSession,
    auth: &DeviceAuthority,
    fs_door: CapHandle,
    door_mint: CapHandle,
    bdf: usize,
    server: &mut ServerLoop,
    handler: &mut impl Handler,
) -> Option<()> {
    let frame = CapHandle(nomad::mem::mem_alloc_kind(auth.pool, CapKind::Ref, 0).ok()?);
    let result = (|| {
        nomad::mem::mem_map(
            frame, CapKind::Owned, auth.as_cap, CapKind::Ref, MEDIA_NAME_VA,
            Rights::READ.union(Rights::WRITE),
        ).ok()?;
        let name = alloc::format!("vd{bdf:04x}\0");
        // SAFETY: the mapped frame belongs to this task and the name fits it.
        unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), MEDIA_NAME_VA as *mut u8, name.len()) };
        nomad::mem::mem_unmap_kind(auth.as_cap, CapKind::Ref, MEDIA_NAME_VA, 4096).ok()?;
        let endpoint = CapHandle(nomad::cap::cap_mint(
            door_mint, CapKind::Ref, Rights::WRITE.union(Rights::TRANSFER), 0,
        ).ok()?);
        let Some(label) = nomad::cap::cap_mint(
            frame, CapKind::Owned, Rights::READ.union(Rights::MAP).union(Rights::TRANSFER), 0,
        ).ok() else {
            let _ = nomad::cap::cap_destroy(endpoint);
            return None;
        };
        let label = CapHandle(label);
        let id = fs::FS_VIRTIO_MEDIA_PREFIX | bdf as u64;
        let void = CapHandle(fs::VOID_CAP as usize);
        let caps = [endpoint, label, void, void];
        let mut msg = MsgRegs::invocation(0, [fs::FS_OP_MEDIA_ARRIVE, id, id, 0], caps.map(|cap| cap.0 as u64));
        let mut peer = nomad::session::peer_progress(fs_door, CapKind::Ref);
        let response = session.call_with_progress(&mut msg, &caps, &mut [void; 4], || {
            // The FS connects to GIO and probes the medium before replying.
            server.poll_once(handler).map_err(|_| SessionError::Closed)?;
            peer()
        });
        if response.is_err() {
            let _ = nomad::cap::cap_destroy(endpoint);
            let _ = nomad::cap::cap_destroy(label);
            return None;
        }
        if msg.r[1] != id || msg.r[2] != fs::FS_OK || msg.r[3] != id {
            return None;
        }
        if msg.r[4] == fs::FS_OK {
            nomad::log::log(b"disk: medium mounted");
        } else {
            nomad::log::log(b"disk: medium registered");
        }
        Some(())
    })();
    let _ = nomad::cap::cap_destroy_owned(frame);
    result
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // The heap first (the loader's tranche page at arg0).
    // SAFETY: the loader mapped the tranche page before TASK_START.
    if !unsafe { libmalloc::global::init_from_tranche(arg0) } {
        nomad::task::task_exit(3);
    }
    let Some(auth) = bring_up_tranche(arg0) else {
        boot_fail("disk: tranche incomplete", 2);
    };
    let Some(config) = auth.mmio.first() else {
        boot_fail("disk: no config window in tranche", 2);
    };

    let (bus, device, function) = if auth.ecam_slice || auth.ecam_fid != 0 {
        (
            ((auth.ecam_fid >> 8) & 0xFF) as u8,
            ((auth.ecam_fid >> 3) & 0x1F) as u8,
            (auth.ecam_fid & 0x07) as u8,
        )
    } else {
        FALLBACK_DEVICE_FUNCTION
    };
    let bdf = nomad::dma::bdf(bus.into(), device.into(), function.into());
    let (dev, dev_kind) = match auth.device {
        Some(h) => (h, CapKind::Ref),
        None => match nomad::dma::device_register(config.frame, CapKind::Ref, bdf) {
            SysResult::Ok(h) => (CapHandle(h), CapKind::Owned),
            SysResult::Err(c) => {
                let mut tag = *b"disk: device_register refused 000";
                let code_offset = tag.len() - 3;
                hex_tag(&mut tag[code_offset..], c as u64);
                boot_fail_core(&tag, 3);
            }
        },
    };

    // The share state: pool draws, device steers, own AS maps.
    if ioserver_disk::virtio::init_hal_kinds(auth.pool, CapKind::Ref, dev, dev_kind, auth.as_cap).is_err() {
        boot_fail("disk: init_hal failed (alloc/map/attach)", 3);
    }

    // Publish the BAR spans for the Hal's phys→virt lookup (every
    // ROLE_MMIO after the config window, by the tranche's order).
    for span in auth.mmio.iter().skip(1) {
        ioserver_disk::virtio::register_bar(span.phys, span.pages * 0x1000, span.va);
    }

    let ecam = EcamConfigAccess {
        base: config.va,
        bus_range: bus,
        slice: auth.ecam_slice,
    };
    let device_function = virtio_drivers::transport::pci::bus::DeviceFunction {
        bus,
        device,
        function,
    };
    // The cache wraps the backend once — the dispatcher and every
    // device path behind the [`BlockDevice`] seam stay untouched.
    let mut volume = match VirtioBlkDevice::bring_up(device_function, ecam) {
        Ok(blk) => match Volume::new(BlockCache::new(blk, CACHE_BLOCKS)) {
            Ok(volume) => volume,
            Err(_) => boot_fail("disk: cache volume failed", 3),
        },
        Err(_) => boot_fail("disk: virtio-blk bring-up failed", 3),
    };
    let mut resolver = FrameResolverReal::with_window(
        auth.as_cap, CLIENT_FRAME_BASE, CLIENT_FRAME_CEILING,
    );
    let mut server = ServerLoop::bind_conveyed(auth.doorbell, auth.as_cap)
        .unwrap_or_else(|error| exit(loop_exit(error)));
    let mut handler = DiskHandler::new(&mut volume, &mut resolver);
    let media = announce(&auth, bdf, &mut server, &mut handler);
    if media.is_none() && auth.media.is_some() {
        nomad::log::log(b"disk: media registration failed");
    }
    let code = loop_exit(server.run(&mut handler));
    if let Some(session) = media {
        session.disconnect(auth.as_cap, CapKind::Ref);
    }
    nomad::log::log(b"disk: run returned an error");
    exit(code);
}

/// Three hex digits into `out` (the refusal-code tail of a boot tag).
fn hex_tag(out: &mut [u8], v: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (i, slot) in out.iter_mut().rev().enumerate() {
        *slot = DIGITS[((v >> (i * 4)) & 0xF) as usize];
    }
}

/// The boot failure's voice: the tag rides the log ring (the honest
/// nomad v1 — PORT.md's gap table lists the missing `SYS_LOG`), then
/// the exit with its code.
fn boot_fail(tag: &str, code: u32) -> ! {
    nomad::log::log(tag.as_bytes());
    exit(code);
}

/// The tagged core (a pre-built line — no formatting at boot-fail time).
fn boot_fail_core(tag: &[u8], code: u32) -> ! {
    nomad::log::log(tag);
    exit(code);
}

/// Task exit: `TASK_EXIT` (the nomad kill-path — the supervisor's
/// `TASK_EXIT_BIND` watch fires, the process tears down).
fn exit(code: u32) -> ! {
    nomad::task::task_exit(code as usize);
}
