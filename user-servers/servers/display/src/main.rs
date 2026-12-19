//! srv-display on the target: the boot framebuffer behind the display
//! protocol (DISPLAY.md, stage 1 of §7).
//!
//! ## The birthright tranche
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the framebuffer and buffer views) |
//! | `ROLE_DOORBELL` | the service channel (the loop parks here) |
//! | `ROLE_POOL` | the buffers' memory |
//! | `ROLE_DISPLAY` | the boot framebuffer (badge = geometry, aux = pages, height above bit 32) |
//! | `ROLE_DOOR_MINT` | a sender per connection (optional) |
//! | `ROLE_SERVICE` (`devs`) | srv-dev's door: wait for its PCI scan (optional) |
//!
//! ## Exit codes
//!
//! | code | why |
//! |---|---|
//! | 1 | the tranche is missing a role, or the geometry does not fit its span |
//! | 2 | the framebuffer mapping was refused |
//! | 3 | the heap could not be armed |
//! | 0x100+ | the loop's error word (a kernel code; 0x2xx a transport code) |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::session::{ClientSession, SessionError};
use nomad::mem::MapCache;
use nomad::SysResult;
use srv_display::core::{Display, KernelError, Memory};
use srv_display::gop::{Geometry, Gop};

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[cfg_attr(not(test), panic_handler)]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"dsp: panic");
    if let Some(loc) = info.location() {
        let mut tag: [u8; 32] = *b"dsp: panic at line=XXXX.........";
        hex_into(&mut tag[19..23], loc.line() as u64);
        nomad::log::log(&tag);
    }
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    unreachable!()
}

fn hex_into(out: &mut [u8], v: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let n = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = DIGITS[((v >> ((n - 1 - i) * 4)) & 0xF) as usize];
    }
}

fn fail(tag: &[u8], code: usize) -> ! {
    nomad::log::log(tag);
    nomad::task::task_exit(code);
}

/// Where the framebuffer maps: below the session windows, clear of
/// the loader's fixed area and of the buffer views.
const FB_VA: u64 = 0x0000_0002_1000_0000;
/// Where a request's configuration frame is looked at for one copy.
const REQUEST_VA: u64 = 0x0000_0002_0F00_0000;
/// The ring of the one short session with srv-dev.
const DEV_RING_VA: usize = 0x0000_0002_0E00_0000;
/// The brand of srv-dev's client door (`devabi::DEV_BRAND_SERVICE`).
const DEV_BRAND: u64 = u32::from_le_bytes(*b"devs") as u64;
/// How long the PCI scan may hold the first frame back.
const SCAN_WAIT_SECONDS: usize = 10;

/// The tranche's authority.
struct Authority {
    as_cap: CapHandle,
    doorbell: CapHandle,
    pool: u64,
    fb: u64,
    fb_badge: u64,
    fb_aux: u64,
    /// srv-dev's door, 0 when the stand has none.
    dev: u64,
}

fn authority(tranche_va: usize) -> Option<Authority> {
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let t = nomad::tranche::Tranche::parse(page)?;
    let fb = t.first(nomad::tranche::ROLE_DISPLAY)?;
    Some(Authority {
        as_cap: CapHandle(t.first(nomad::tranche::ROLE_SELF_AS)?.handle as usize),
        doorbell: CapHandle(t.first(nomad::tranche::ROLE_DOORBELL)?.handle as usize),
        pool: t.first(nomad::tranche::ROLE_POOL)?.handle,
        fb: fb.handle,
        fb_badge: fb.badge,
        fb_aux: fb.aux,
        dev: t
            .all(nomad::tranche::ROLE_SERVICE)
            .find(|e| e.badge == DEV_BRAND)
            .map_or(0, |e| e.handle),
    })
}

/// Waits until srv-dev has walked the PCI bus.
///
/// The walk measures BARs with memory decode off, the video card's
/// included, and a pixel written in that window is lost. srv-dev accepts
/// connections only after the walk, so an accepted one is the signal.
/// A silent srv-dev delays the screen, it does not take it away.
fn wait_for_pci_scan(auth: &Authority) {
    if auth.dev == 0 {
        return;
    }
    let (SysResult::Ok(now), SysResult::Ok(freq)) = (nomad::time::time_now(), nomad::time::time_freq()) else {
        return;
    };
    let SysResult::Ok(pause) = nomad::sleep::sleep_handle_create() else {
        return;
    };
    let deadline = now.saturating_add(freq.saturating_mul(SCAN_WAIT_SECONDS));
    let session = ClientSession::connect_conveyed_with_progress(
        nomad::caps::handle_of(auth.dev),
        nomad::caps::kind_of(auth.dev),
        nomad::caps::handle_of(auth.pool),
        auth.as_cap,
        DEV_RING_VA,
        || match nomad::time::time_now() {
            SysResult::Ok(now) if now < deadline => {
                let _ = nomad::sleep::sleep_wait_until(CapHandle(pause), CapKind::Owned, now + freq / 1000);
                Ok(())
            }
            _ => Err(SessionError::Closed),
        },
    );
    match session {
        Ok(session) => session.disconnect(auth.as_cap, CapKind::Ref),
        Err(_) => nomad::log::log(b"dsp: srv-dev silent, drawing anyway"),
    }
    let _ = nomad::cap::cap_destroy_owned(CapHandle(pause));
}

/// Maps the framebuffer write-combined (the plain mapping when the
/// kernel refuses WC, which is then the range's own attribute).
fn map_framebuffer(auth: &Authority) -> bool {
    let rights = Rights::READ.union(Rights::WRITE);
    let (fb, kind) = (nomad::caps::handle_of(auth.fb), nomad::caps::kind_of(auth.fb));
    let wc = nomad::mem::mem_map_cache(fb, kind, auth.as_cap, CapKind::Ref, FB_VA as usize, rights, MapCache::WriteCombine);
    matches!(wc, SysResult::Ok(_))
        || matches!(nomad::mem::mem_map(fb, kind, auth.as_cap, CapKind::Ref, FB_VA as usize, rights), SysResult::Ok(_))
}

/// The kernel's memory: frames from the pool, views in our own space.
struct KernelMemory {
    pool: u64,
    as_cap: CapHandle,
}

fn checked(r: SysResult) -> Result<usize, KernelError> {
    match r {
        SysResult::Ok(v) => Ok(v),
        SysResult::Err(c) => Err(KernelError(c as u64)),
    }
}

impl Memory for KernelMemory {
    fn alloc(&mut self, order: u8) -> Result<u64, KernelError> {
        let (pool, kind) = (nomad::caps::handle_of(self.pool), nomad::caps::kind_of(self.pool));
        checked(nomad::mem::mem_alloc_kind(pool, kind, order as usize)).map(nomad::caps::owned_word)
    }

    fn map(&mut self, frame: u64, va: u64) -> Result<(), KernelError> {
        checked(nomad::mem::mem_map(
            nomad::caps::handle_of(frame),
            nomad::caps::kind_of(frame),
            self.as_cap,
            CapKind::Ref,
            va as usize,
            Rights::READ.union(Rights::WRITE),
        ))
        .map(|_| ())
    }

    fn unmap(&mut self, va: u64, bytes: u64) {
        if bytes != 0 {
            let _ = nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, va as usize, bytes as usize);
        }
    }

    fn mint_client(&mut self, frame: u64) -> Result<u64, KernelError> {
        // TRANSFER: the ref is minted for its reply, which moves it.
        let rights = Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER);
        checked(nomad::cap::cap_mint(nomad::caps::handle_of(frame), nomad::caps::kind_of(frame), rights, 0))
            .map(|h| h as u64)
    }

    fn drop_cap(&mut self, cap: u64) {
        let handle = nomad::caps::handle_of(cap);
        let _ = match nomad::caps::kind_of(cap) {
            CapKind::Owned => nomad::cap::cap_destroy_owned(handle),
            _ => nomad::cap::cap_destroy(handle),
        };
    }

    fn free(&mut self, frame: u64) {
        // Every client ref and mapping dies, then the frames go back.
        let handle = nomad::caps::handle_of(frame);
        let _ = nomad::cap::cap_revoke(handle);
        let _ = nomad::cap::cap_destroy_owned(handle);
    }

    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<(), KernelError> {
        // One page is all a configuration needs (AtomicFrame is 144 bytes).
        checked(nomad::mem::mem_map(
            nomad::caps::handle_of(cap),
            nomad::caps::kind_of(cap),
            self.as_cap,
            CapKind::Ref,
            REQUEST_VA as usize,
            Rights::READ,
        ))?;
        // SAFETY: the map above covers the frame's first page; the
        // client may write meanwhile, so the copy is volatile.
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile((REQUEST_VA as *const u8).add(i)) };
        }
        let _ = nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, REQUEST_VA as usize, 4096);
        Ok(())
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // SAFETY: the loader mapped the tranche page before TASK_START.
    if !unsafe { libmalloc::global::init_from_tranche(arg0) } {
        nomad::task::task_exit(3);
    }
    let Some(auth) = authority(arg0) else {
        fail(b"dsp: tranche incomplete", 1);
    };
    let Some(geometry) = Geometry::from_tranche(auth.fb_badge, auth.fb_aux) else {
        fail(b"dsp: bad framebuffer geometry", 1);
    };
    if !map_framebuffer(&auth) {
        fail(b"dsp: framebuffer map refused", 2);
    }
    wait_for_pci_scan(&auth);
    // The generation tells this instance's revisions from a previous
    // one's: a restarted server must not accept a PRESENT drawn for
    // the old one. Zero is never a generation.
    let generation = (nomad::random::u64().unwrap_or(1) as u32).max(1);
    let memory = KernelMemory { pool: auth.pool, as_cap: auth.as_cap };
    let card = srv_display::modeset::Modeset::new(srv_display::gop::GopCard::new(geometry, generation));
    let mut display = Display::new(memory, Gop { geometry, base: FB_VA }, generation)
        .with_modeset(alloc::boxed::Box::new(card));
    nomad::log::log(b"dsp: up, GOP backend");
    let code = srv_display::serve::run(&mut display, auth.doorbell, auth.as_cap);
    nomad::log::log(b"dsp: loop ended");
    nomad::task::task_exit(code as usize);
}
