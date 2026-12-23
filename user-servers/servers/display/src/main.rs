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
//! | `ROLE_DOOR_MINT` | a sender per connection, and the wake lanes of srv-dev and the video driver (optional) |
//! | `ROLE_SERVICE` (`devv`) | srv-dev's door: wait for its PCI scan, claim the video driver, stop it when its card is lost (optional) |
//!
//! ## Exit codes
//!
//! | code | why |
//! |---|---|
//! | 1 | the tranche is missing a role, the geometry does not fit its span, or there is no clock |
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
use nomad::wire::{MsgRegs, VOID_CAP};
use srv_display::core::{Display, KernelError, Memory};
use srv_display::gop::{Geometry, Gop};
use srv_display::modeset::Backend;
use srv_display::remote::{Link, LinkDown, Remote};
use srv_display::screen::{Cards, Screen};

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
/// How long it may take to a working card: srv-dev reads the driver from
/// the disk and starts it, and one that dies at once is started again.
const CLAIM_WAIT_SECONDS: usize = 20;
/// How long one call to the driver may take. A silent card costs the
/// driver three seconds once, then it answers at once; past this the
/// driver itself hangs, and a restart takes less than a second.
const CARD_WAIT_SECONDS: usize = 5;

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
#[derive(Clone, Copy)]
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

    /// `TIME_NOW` in `seconds`.
    fn after(&self, seconds: usize) -> usize {
        let now = nomad::time::time_now().unwrap_or(usize::MAX);
        now.saturating_add(self.freq.saturating_mul(seconds))
    }

    /// The progress check of one wait. The first looks only yield: a
    /// driver answers a page flip within microseconds.
    fn until(&self, deadline: usize) -> impl FnMut() -> Result<(), SessionError> {
        const EAGER: u32 = 200;
        let (pause, freq) = (self.pause, self.freq);
        let mut looks = 0u32;
        move || match nomad::time::time_now() {
            SysResult::Ok(now) if now < deadline => {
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

    /// Sleeps a twentieth of a second. `false`: the deadline is past.
    fn nap(&self, deadline: usize) -> bool {
        let SysResult::Ok(now) = nomad::time::time_now() else { return false };
        let _ = nomad::sleep::sleep_wait_until(self.pause, CapKind::Owned, now + self.freq / 20);
        now < deadline
    }
}

fn drop_ref(cap: u64) {
    if cap != VOID_CAP {
        let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
    }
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

/// The session with the video card's driver, over its service door.
struct CardLink {
    session: Option<ClientSession>,
    door: CapHandle,
    as_cap: CapHandle,
    patience: Patience,
    /// Nothing more goes over the session.
    down: bool,
}

impl CardLink {
    /// Whether the driver is gone, not merely silent.
    fn died(&self) -> bool {
        self.session.as_ref().is_some_and(ClientSession::is_closed)
    }
}

impl Link for CardLink {
    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> Result<[u64; 4], LinkDown> {
        let session = match &mut self.session {
            Some(session) if !self.down => session,
            _ => {
                caps.into_iter().for_each(drop_ref);
                return Err(LinkDown);
            }
        };
        let deadline = self.patience.after(CARD_WAIT_SECONDS);
        match exchange(session, data, caps, self.patience.until(deadline)) {
            Ok((data, caps)) => {
                // The protocol conveys nothing back.
                caps.into_iter().for_each(drop_ref);
                Ok(data)
            }
            Err(_) => {
                // A late answer would be taken for the next call's, and
                // a driver that restarted knows none of our buffers.
                self.down = true;
                Err(LinkDown)
            }
        }
    }

    fn drop_cap(&mut self, cap: u64) {
        drop_ref(cap);
    }
}

impl Drop for CardLink {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            if self.down {
                session.release_local(self.as_cap, CapKind::Ref);
            } else {
                session.disconnect(self.as_cap, CapKind::Ref);
            }
        }
        drop_ref(self.door.0 as u64);
    }
}

/// The identities of the wake words at this server's door.
const CARD_BADGE: usize = u32::from_le_bytes(*b"dcrd") as usize;
const DEV_BADGE: usize = u32::from_le_bytes(*b"ddev") as usize;

/// srv-dev, and through it the video card's driver.
struct Desk {
    auth: Authority,
    patience: Patience,
    /// The catalogue id of the claimed card.
    device: u64,
    /// srv-dev wakes this server when a driver comes, goes or dies.
    subscribed: bool,
}

/// How one try for the card ended.
enum Attempt {
    Card(Remote<CardLink>),
    /// There is no card to show anything on.
    Nothing,
    /// The driver died meanwhile, and srv-dev starts another.
    Died,
    /// The driver runs and does not get an answer from the card.
    Silent,
}

impl Desk {
    /// Opens a session with srv-dev.
    ///
    /// srv-dev accepts connections only after it has walked the PCI bus,
    /// and the first frame must wait for that: the walk measures BARs
    /// with memory decode off, the video card's included, and a pixel
    /// written in that window is lost. A silent srv-dev delays the
    /// screen, it does not take it away.
    fn dev(&self) -> Option<ClientSession> {
        if self.auth.dev == 0 {
            return None;
        }
        let session = ClientSession::connect_conveyed_with_progress(
            nomad::caps::handle_of(self.auth.dev),
            nomad::caps::kind_of(self.auth.dev),
            nomad::caps::handle_of(self.auth.pool),
            self.auth.as_cap,
            DEV_RING_VA,
            self.patience.until(self.patience.after(SCAN_WAIT_SECONDS)),
        );
        if session.is_err() {
            nomad::log::log(b"dsp: srv-dev is silent");
        }
        session.ok()
    }

    /// One request to srv-dev. The reply's cap is the caller's.
    fn ask(&self, dev: &mut ClientSession, opcode: u64, key: u64, aux: u64, cap: u64, deadline: usize) -> Option<devabi::Reply> {
        let request = devabi::Request { opcode, tag: 0, key, aux, fs_cap: cap };
        let (mut data, mut caps) = ([0; 4], [VOID_CAP; 4]);
        request.encode(&mut data, &mut caps);
        let (data, caps) = exchange(dev, data, caps, self.patience.until(deadline)).ok()?;
        let reply = devabi::Reply::decode(&data, &caps);
        caps.into_iter().filter(|&c| c != reply.out_cap).for_each(drop_ref);
        Some(reply)
    }

    /// A sender of this server's own doorbell for wake words.
    fn wake_lane(&self, badge: usize) -> Option<u64> {
        if self.auth.door_mint == 0 {
            return None;
        }
        let rights = Rights::WRITE.union(Rights::TRANSFER);
        nomad::cap::cap_mint(CapHandle(self.auth.door_mint as usize), CapKind::Ref, rights, badge).ok().map(|h| h as u64)
    }

    /// A driver may die while nobody draws: srv-dev's word makes the
    /// server look at the card.
    fn subscribe(&mut self, dev: &mut ClientSession) {
        if self.subscribed {
            return;
        }
        if let Some(lane) = self.wake_lane(DEV_BADGE) {
            let deadline = self.patience.after(SCAN_WAIT_SECONDS);
            let reply = self.ask(dev, devabi::DEV_OP_SUBSCRIBE, 0, 0, lane, deadline);
            self.subscribed = reply.is_some_and(|r| r.status == devabi::DEV_OK);
        }
    }

    /// Stops the driver, and srv-dev resets the card.
    fn release(&self, dev: &mut ClientSession) {
        let deadline = self.patience.after(SCAN_WAIT_SECONDS);
        let _ = self.ask(dev, devabi::DEV_OP_RELEASE, self.device, 0, VOID_CAP, deadline);
    }

    /// Claims the first video card and reads it.
    fn attempt(&mut self, dev: &mut ClientSession, generation: u32, deadline: usize) -> Attempt {
        let key = devabi::dev_class_key(devabi::DEV_CLASS_DISPLAY, 1);
        let first = devabi::dev_selector(devabi::DEV_SEL_INDEX, 0);
        match self.ask(dev, devabi::DEV_OP_DESCRIBE, key, first, VOID_CAP, deadline) {
            Some(card) if card.status == devabi::DEV_OK => self.device = card.result0,
            _ => return Attempt::Nothing,
        }
        let door = match self.ask(dev, devabi::DEV_OP_CLAIM_CLASS, key, first, VOID_CAP, deadline) {
            Some(r) if r.status == devabi::DEV_OK && r.out_cap != VOID_CAP => CapHandle(r.out_cap as usize),
            // The door of a driver that is just dying.
            Some(r) if r.status == devabi::DEV_E_IO => return Attempt::Died,
            _ => return Attempt::Nothing,
        };
        let session = ClientSession::connect_conveyed_with_progress(
            door,
            CapKind::Ref,
            nomad::caps::handle_of(self.auth.pool),
            self.auth.as_cap,
            CARD_RING_VA,
            self.patience.until(deadline),
        );
        let Ok(session) = session else {
            drop_ref(door.0 as u64);
            return Attempt::Died;
        };
        let link = CardLink {
            session: Some(session),
            door,
            as_cap: self.auth.as_cap,
            patience: self.patience,
            down: false,
        };
        match Remote::new(link, generation) {
            Ok(mut card) if card.topology().default_route().is_some() => {
                if let Some(lane) = self.wake_lane(CARD_BADGE) {
                    card.set_wake(lane);
                }
                Attempt::Card(card)
            }
            // Without a monitor on the card the firmware's screen is the
            // one that may be seen.
            Ok(_) => Attempt::Nothing,
            Err(link) if link.died() => Attempt::Died,
            Err(_) => Attempt::Silent,
        }
    }
}

impl Cards for Desk {
    type Link = CardLink;

    fn open(&mut self, generation: u32) -> Option<Remote<CardLink>> {
        let mut dev = self.dev()?;
        self.subscribe(&mut dev);
        let deadline = self.patience.after(CLAIM_WAIT_SECONDS);
        // A driver found running may have lost its card before this
        // server started: a fresh one gets a try.
        let mut stopped = false;
        let card = loop {
            match self.attempt(&mut dev, generation, deadline) {
                Attempt::Card(card) => break Some(card),
                Attempt::Nothing => break None,
                Attempt::Silent => {
                    self.release(&mut dev);
                    if core::mem::replace(&mut stopped, true) {
                        break None;
                    }
                }
                Attempt::Died => {}
            }
            if !self.patience.nap(deadline) {
                self.release(&mut dev);
                break None;
            }
        };
        dev.disconnect(self.auth.as_cap, CapKind::Ref);
        nomad::log::log(if card.is_some() { b"dsp: video card".as_slice() } else { b"dsp: no video card" });
        card
    }

    fn retire(&mut self, mut link: CardLink) {
        nomad::log::log(b"dsp: the video card is lost");
        if !link.died() {
            if let Some(mut dev) = self.dev() {
                self.release(&mut dev);
                dev.disconnect(self.auth.as_cap, CapKind::Ref);
            }
        }
        // No goodbye: nobody is there to read it.
        link.down = true;
    }

    fn now_ms(&mut self) -> u64 {
        nomad::time::time_now().unwrap_or(0) as u64 / (self.patience.freq as u64 / 1000).max(1)
    }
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
    let Some(patience) = Patience::new() else {
        fail(b"dsp: no clock", 1);
    };
    let memory = KernelMemory { pool: auth.pool, as_cap: auth.as_cap };
    let (doorbell, as_cap) = (auth.doorbell, auth.as_cap);
    let desk = Desk { auth, patience, device: 0, subscribed: false };
    let screen = Screen::new(desk, Gop::new(geometry, FB_VA, generation));
    nomad::log::log(if screen.has_card() { b"dsp: up, video card backend".as_slice() } else { b"dsp: up, GOP backend" });
    let mut display = Display::new(memory, screen);
    let code = srv_display::serve::run(&mut display, doorbell, as_cap);
    nomad::log::log(b"dsp: loop ended");
    nomad::task::task_exit(code as usize);
}
