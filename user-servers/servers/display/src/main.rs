//! srv-display on the target: the first video card srv-dev has a driver
//! for, or the boot framebuffer (DISPLAY.md §12).
//!
//! ## The birthright tranche
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the framebuffer and buffer views) |
//! | `ROLE_DOORBELL` | the service channel (the loop parks here) |
//! | `ROLE_POOL` | the buffers' memory |
//! | `ROLE_DISPLAY` | the boot framebuffer (badge = geometry, aux = pages, height above bit 32) |
//! | `ROLE_DOOR_MINT` | a sender per connection, and the video driver's wake lane (optional) |
//! | `ROLE_SERVICE` (`devv`) | srv-dev's door: wait for its PCI scan, claim the video driver (optional) |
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
use alloc::boxed::Box;
use nomad::wire::{MsgRegs, VOID_CAP};
use srv_display::core::{Display, KernelError, Memory};
use srv_display::gop::{Geometry, Gop};
use srv_display::modeset::Backend;
use srv_display::remote::{Link, LinkDown, Remote};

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
/// The ring of the session with the video card's driver.
const CARD_RING_VA: usize = 0x0000_0002_0D00_0000;
/// How long the PCI scan may hold the first frame back.
const SCAN_WAIT_SECONDS: usize = 10;
/// How long the claim may take: srv-dev reads the driver from the disk
/// and starts it.
const CLAIM_WAIT_SECONDS: usize = 20;
/// How long one call to the driver may take. The driver itself gives a
/// command three seconds, and a modeset is a handful of them.
const CARD_WAIT_SECONDS: usize = 15;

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
    /// Mint authority over the own door, 0 without it.
    door_mint: u64,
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
            .find(|e| e.badge == devabi::DEV_BRAND_DISPLAY)
            .map_or(0, |e| e.handle),
        door_mint: t.first(nomad::tranche::ROLE_DOOR_MINT).map_or(0, |e| e.handle),
    })
}

/// Lets a session wait for its peer, a millisecond at a time, until a
/// deadline.
struct Patience {
    pause: CapHandle,
    freq: usize,
}

impl Patience {
    fn new() -> Option<Self> {
        let (SysResult::Ok(freq), SysResult::Ok(pause)) = (nomad::time::time_freq(), nomad::sleep::sleep_handle_create())
        else {
            return None;
        };
        Some(Patience { pause: CapHandle(pause), freq })
    }

    /// The progress check of one wait of `seconds`. The first looks only
    /// yield: a driver answers a page flip within microseconds.
    fn wait(&self, seconds: usize) -> impl FnMut() -> Result<(), SessionError> {
        const EAGER: u32 = 200;
        let (pause, freq) = (self.pause, self.freq);
        let deadline = nomad::time::time_now().ok().map(|now| now.saturating_add(freq.saturating_mul(seconds)));
        let mut looks = 0u32;
        move || match (nomad::time::time_now(), deadline) {
            (SysResult::Ok(now), Some(deadline)) if now < deadline => {
                looks = looks.saturating_add(1);
                if looks < EAGER {
                    let _ = nomad::task::task_yield();
                } else {
                    let _ = nomad::sleep::sleep_wait_until(pause, CapKind::Owned, now + freq / 1000);
                }
                Ok(())
            }
            _ => Err(SessionError::Closed),
        }
    }
}

/// Opens a session with srv-dev.
///
/// srv-dev accepts connections only after it has walked the PCI bus,
/// and the first frame must wait for that: the walk measures BARs with
/// memory decode off, the video card's included, and a pixel written in
/// that window is lost. A silent srv-dev delays the screen, it does not
/// take it away.
fn open_dev(auth: &Authority, patience: &Patience) -> Option<ClientSession> {
    if auth.dev == 0 {
        return None;
    }
    let session = ClientSession::connect_conveyed_with_progress(
        nomad::caps::handle_of(auth.dev),
        nomad::caps::kind_of(auth.dev),
        nomad::caps::handle_of(auth.pool),
        auth.as_cap,
        DEV_RING_VA,
        patience.wait(SCAN_WAIT_SECONDS),
    );
    if session.is_err() {
        nomad::log::log(b"dsp: srv-dev silent, drawing anyway");
    }
    session.ok()
}

/// Asks srv-dev for the driver of the first video card: its door, or
/// `None` when the machine has no card with a driver.
fn claim_card(dev: &mut ClientSession, patience: &Patience) -> Option<CapHandle> {
    let request = devabi::Request {
        opcode: devabi::DEV_OP_CLAIM_CLASS,
        tag: 0,
        key: devabi::dev_class_key(devabi::DEV_CLASS_DISPLAY, 1),
        aux: devabi::dev_selector(devabi::DEV_SEL_INDEX, 0),
        fs_cap: VOID_CAP,
    };
    let (mut data, mut caps) = ([0; 4], [VOID_CAP; 4]);
    request.encode(&mut data, &mut caps);
    let (data, caps) = exchange(dev, data, caps, patience.wait(CLAIM_WAIT_SECONDS)).ok()?;
    let reply = devabi::Reply::decode(&data, &caps);
    let door = (reply.status == devabi::DEV_OK && reply.out_cap != VOID_CAP).then_some(reply.out_cap);
    for cap in caps.into_iter().filter(|&c| c != VOID_CAP && Some(c) != door) {
        let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
    }
    door.map(|cap| CapHandle(cap as usize))
}

/// One call over a session: the four words and the caps both ways.
fn exchange(
    session: &mut ClientSession,
    data: [u64; 4],
    caps: [u64; 4],
    progress: impl FnMut() -> Result<(), SessionError>,
) -> Result<([u64; 4], [u64; 4]), SessionError> {
    let mut msg = MsgRegs::ZEROED;
    msg.r[1..5].copy_from_slice(&data);
    let mut back = [CapHandle(VOID_CAP as usize); 4];
    session.call_with_progress(&mut msg, &caps.map(|c| CapHandle(c as usize)), &mut back, progress)?;
    Ok(([msg.r[1], msg.r[2], msg.r[3], msg.r[4]], back.map(|c| c.0 as u64)))
}

/// The session with the video card's driver.
struct CardLink {
    session: ClientSession,
    patience: Patience,
    down: bool,
}

impl Link for CardLink {
    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> Result<[u64; 4], LinkDown> {
        if self.down {
            for cap in caps.into_iter().filter(|&c| c != VOID_CAP) {
                self.drop_cap(cap);
            }
            return Err(LinkDown);
        }
        match exchange(&mut self.session, data, caps, self.patience.wait(CARD_WAIT_SECONDS)) {
            Ok((data, caps)) => {
                // The protocol conveys nothing back.
                for cap in caps.into_iter().filter(|&c| c != VOID_CAP) {
                    self.drop_cap(cap);
                }
                Ok(data)
            }
            Err(_) => {
                // A late answer would be taken for the next call's, and
                // a driver that restarted knows none of our buffers.
                self.down = true;
                nomad::log::log(b"dsp: the video driver is gone");
                Err(LinkDown)
            }
        }
    }

    fn drop_cap(&mut self, cap: u64) {
        let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
    }
}

/// The identity of the driver's wake words at this server's door.
const CARD_BADGE: usize = u32::from_le_bytes(*b"dcrd") as usize;

/// A sender of this server's own doorbell for the video driver.
fn wake_lane(auth: &Authority) -> Option<u64> {
    if auth.door_mint == 0 {
        return None;
    }
    let rights = Rights::WRITE.union(Rights::TRANSFER);
    nomad::cap::cap_mint(CapHandle(auth.door_mint as usize), CapKind::Ref, rights, CARD_BADGE).ok().map(|h| h as u64)
}

/// The first video card with a driver and a monitor.
fn open_card(auth: &Authority, dev: &mut ClientSession, patience: Patience, generation: u32) -> Option<Remote<CardLink>> {
    let door = claim_card(dev, &patience)?;
    let session = ClientSession::connect_conveyed_with_progress(
        door,
        CapKind::Ref,
        nomad::caps::handle_of(auth.pool),
        auth.as_cap,
        CARD_RING_VA,
        patience.wait(CARD_WAIT_SECONDS),
    );
    let Ok(session) = session else {
        nomad::log::log(b"dsp: the video driver refused us");
        return None;
    };
    let unused = match Remote::new(CardLink { session, patience, down: false }, generation) {
        // Without a monitor on the card the firmware's screen is the
        // one that may be seen.
        Ok(mut card) if card.topology().default_route().is_some() => {
            if let Some(lane) = wake_lane(auth) {
                card.set_wake(lane);
            }
            return Some(card);
        }
        Ok(card) => card.into_link(),
        Err(link) => link,
    };
    nomad::log::log(b"dsp: no monitor on the card");
    if unused.down {
        unused.session.release_local(auth.as_cap, CapKind::Ref);
    } else {
        unused.session.disconnect(auth.as_cap, CapKind::Ref);
    }
    None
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

fn mint(frame: u64, rights: Rights) -> Result<u64, KernelError> {
    checked(nomad::cap::cap_mint(nomad::caps::handle_of(frame), nomad::caps::kind_of(frame), rights, 0)).map(|h| h as u64)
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
        mint(frame, Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER))
    }

    fn mint_card(&mut self, frame: u64) -> Result<u64, KernelError> {
        // No WRITE: the card reads the image and changes nothing.
        mint(frame, Rights::READ.union(Rights::MAP).union(Rights::TRANSFER))
    }

    fn wake(&mut self, lane: u64) -> bool {
        match nomad::ipc::ipc_try_send(nomad::caps::handle_of(lane), nomad::caps::kind_of(lane), 1) {
            SysResult::Ok(_) | SysResult::Err(nomad::abi::code::IPC_WOULD_BLOCK) => true,
            SysResult::Err(_) => false,
        }
    }

    fn now(&mut self) -> u64 {
        nomad::time::time_now().unwrap_or(0) as u64
    }

    fn drop_cap(&mut self, cap: u64) {
        let handle = nomad::caps::handle_of(cap);
        let _ = match nomad::caps::kind_of(cap) {
            CapKind::Owned => nomad::cap::cap_destroy_owned(handle),
            _ => nomad::cap::cap_destroy(handle),
        };
    }

    fn free(&mut self, frame: u64) -> Result<(), KernelError> {
        // Every client ref and mapping dies, then the frames go back.
        // The kernel refuses while a device maps the frame.
        checked(nomad::cap::cap_revoke(nomad::caps::handle_of(frame))).map(|_| ())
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
    // The generation tells this instance's revisions from a previous
    // one's: a restarted server must not accept a PRESENT drawn for
    // the old one. Zero is never a generation.
    let generation = (nomad::random::u64().unwrap_or(1) as u32).max(1);
    let patience = Patience::new();
    let mut dev = patience.as_ref().and_then(|p| open_dev(&auth, p));
    let remote = match (dev.as_mut(), patience) {
        (Some(dev), Some(patience)) => open_card(&auth, dev, patience, generation),
        _ => None,
    };
    if let Some(dev) = dev {
        dev.disconnect(auth.as_cap, CapKind::Ref);
    }
    let card: Box<dyn Backend> = match remote {
        Some(card) => {
            nomad::log::log(b"dsp: up, video card backend");
            Box::new(card)
        }
        None => {
            nomad::log::log(b"dsp: up, GOP backend");
            Box::new(Gop::new(geometry, FB_VA, generation))
        }
    };
    let memory = KernelMemory { pool: auth.pool, as_cap: auth.as_cap };
    let mut display = Display::new(memory, card);
    let code = srv_display::serve::run(&mut display, auth.doorbell, auth.as_cap);
    nomad::log::log(b"dsp: loop ended");
    nomad::task::task_exit(code as usize);
}
