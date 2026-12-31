//! srv-audio on the target.
//!
//! ## The birthright tranche
//!
//! | tranche role | authority |
//! |---|---|
//! | `ROLE_SELF_AS` | own address space (the rings and the card's buffer) |
//! | `ROLE_DOORBELL` | the service channel (the loop parks here) |
//! | `ROLE_POOL` | the buffer's memory, and the sessions with srv-dev and the driver |
//! | `ROLE_DOOR_MINT` | a sender per connection, and the driver's wake lane |
//! | `ROLE_SERVICE` (`deva`) | srv-dev's door: claim the sound card's driver |
//!
//! | exit code | why |
//! |---|---|
//! | 1 | the tranche is missing a role, or there is no clock |
//! | 3 | the heap could not be armed |
//! | 0x100+ | the loop's error word (a kernel code; 0x2xx a transport code) |

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec::Vec;
use audioabi::backend::*;
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::ring::{EventFrame, Ring};
use nomad::server::{Handler, LoopError, Reply, ReplyToken, ServerLoop};
use nomad::session::{ClientSession, SessionError};
use nomad::wire::MsgRegs;
use srv_audio::core::{Card, Lost, Sound, World, PERIOD, PERIODS, PERIOD_BYTES};
use srv_audio::mixer::{Corrupt, Frame, Source, FRAME_BYTES};

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[cfg_attr(not(test), panic_handler)]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(alloc::format!("srv-audio: {info}").as_bytes());
    // A fault, not an exit: init starts a server that crashed again.
    // SAFETY: `ud2` is a valid, side-effect-free fault on x86-64.
    unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
    nomad::task::task_exit(8)
}

/// The card's buffer: PERIODS periods in one order-3 frame.
const BUFFER_VA: u64 = 0x0000_0002_1000_0000;
const BUFFER_ORDER: usize = 3;
const _: () = assert!(PERIODS * PERIOD_BYTES <= 4096 << BUFFER_ORDER);
/// The programs' rings, a slot of 64 KiB each.
const RINGS_VA: u64 = 0x0000_0002_3000_0000;
const RING_ORDER: usize = audioabi::AUDIO_RING_ORDER as usize;
const RING_BYTES: usize = 4096 << RING_ORDER;
const DEV_RING_VA: usize = 0x0000_0002_0E00_0000;
const CARD_RING_VA: usize = 0x0000_0002_0D00_0000;
/// How long a program waits for the card at most: srv-dev walks the bus,
/// reads the driver and starts it.
const CLAIM_SECONDS: usize = 10;
/// One call to the driver. It never waits for the card longer than that.
const CARD_SECONDS: usize = 1;
/// After a search without a result the next one waits so long.
const SEARCH_PAUSE_SECONDS: usize = 3;
/// The badge of the driver's wake words at this server's door.
const CARD_BADGE: usize = u32::from_le_bytes(*b"acrd") as usize;

#[derive(Clone, Copy)]
struct Authority {
    as_cap: CapHandle,
    doorbell: CapHandle,
    door_mint: CapHandle,
    pool: u64,
    dev: u64,
}

fn authority(tranche_va: usize) -> Option<Authority> {
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let t = nomad::tranche::Tranche::parse(page)?;
    let handle = |role| t.first(role).map(|e| CapHandle(e.handle as usize));
    Some(Authority {
        as_cap: handle(nomad::tranche::ROLE_SELF_AS)?,
        doorbell: handle(nomad::tranche::ROLE_DOORBELL)?,
        door_mint: handle(nomad::tranche::ROLE_DOOR_MINT)?,
        pool: t.first(nomad::tranche::ROLE_POOL)?.handle,
        dev: t.all(nomad::tranche::ROLE_SERVICE).find(|e| e.badge == devabi::DEV_BRAND_AUDIO)?.handle,
    })
}

fn drop_ref(cap: u64) {
    if cap != VOID_CAP {
        let _ = nomad::cap::cap_destroy(nomad::caps::handle_of(cap));
    }
}

/// Every reference and mapping of an own frame dies, then it goes back.
fn free_frame(frame: u64) {
    let _ = nomad::cap::cap_revoke(nomad::caps::handle_of(frame));
}

/// Lets a call wait for its peer until a deadline.
#[derive(Clone, Copy)]
struct Clock {
    pause: CapHandle,
    freq: usize,
}

impl Clock {
    fn new() -> Option<Self> {
        let pause = CapHandle(nomad::sleep::sleep_handle_create().ok()?);
        Some(Clock { pause, freq: nomad::time::time_freq().ok()? })
    }

    fn after(&self, seconds: usize) -> usize {
        now().saturating_add(self.freq.saturating_mul(seconds))
    }

    /// The first looks only yield: a driver answers in microseconds.
    fn until(&self, deadline: usize) -> impl FnMut() -> Result<(), SessionError> {
        const EAGER: u32 = 200;
        let (clock, mut looks) = (*self, 0u32);
        move || {
            if now() >= deadline {
                return Err(SessionError::Closed);
            }
            looks = looks.saturating_add(1);
            if looks < EAGER {
                let _ = nomad::task::task_yield();
            } else {
                clock.sleep(clock.freq / 1000);
            }
            Ok(())
        }
    }

    fn sleep(&self, ticks: usize) {
        let _ = nomad::sleep::sleep_wait_until(self.pause, CapKind::Owned, now().saturating_add(ticks));
    }
}

fn now() -> usize {
    nomad::time::time_now().unwrap_or(usize::MAX)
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

/// The card behind its driver, and the buffer it plays.
struct Remote {
    session: Option<ClientSession>,
    door: CapHandle,
    as_cap: CapHandle,
    clock: Clock,
    jacks: u64,
    buffer: Option<u64>,
}

impl Remote {
    fn call(&mut self, op: u64, a: u64, b: u64, cap: u64) -> Result<[u64; 2], Lost> {
        let Some(session) = &mut self.session else {
            drop_ref(cap);
            return Err(Lost);
        };
        let wait = self.clock.until(self.clock.after(CARD_SECONDS));
        match exchange(session, [op, 0, a, b], [cap, VOID_CAP, VOID_CAP, VOID_CAP], wait) {
            Ok(([_, AUDIO_BACKEND_OK, r0, r1], _)) => Ok([r0, r1]),
            _ => Err(Lost),
        }
    }

    /// Draws the buffer, shows it to the driver and asks for wake words.
    fn prepare(&mut self, auth: &Authority) -> Result<(), Lost> {
        [self.jacks, _] = self.call(AUDIO_BACKEND_OP_CARD_INFO, 0, 0, VOID_CAP)?;
        let (pool, kind) = (nomad::caps::handle_of(auth.pool), nomad::caps::kind_of(auth.pool));
        let frame = nomad::mem::mem_alloc_kind(pool, kind, BUFFER_ORDER).ok().ok_or(Lost)?;
        let frame = nomad::caps::owned_word(frame);
        self.buffer = Some(frame);
        if !map(self.as_cap, frame, BUFFER_VA) {
            return Err(Lost);
        }
        // SAFETY: mapped just now, and nobody plays it yet.
        unsafe { core::ptr::write_bytes(BUFFER_VA as *mut u8, 0, 4096 << BUFFER_ORDER) };
        let rights = Rights::WRITE.union(Rights::TRANSFER);
        let lane = nomad::cap::cap_mint(auth.door_mint, CapKind::Ref, rights, CARD_BADGE).ok().ok_or(Lost)?;
        self.call(AUDIO_BACKEND_OP_SET_WAKE, 0, 0, lane as u64)?;
        // No WRITE: the card reads the sound and changes nothing.
        let shown = mint(frame, Rights::READ.union(Rights::MAP).union(Rights::TRANSFER)).ok_or(Lost)?;
        self.call(AUDIO_BACKEND_OP_BUFFER, PERIOD_BYTES as u64, PERIODS as u64, shown)?;
        Ok(())
    }

    /// Ends the session, which stops the card, then frees the buffer.
    fn close(mut self) {
        if let Some(session) = self.session.take() {
            if session.is_closed() {
                session.release_local(self.as_cap, CapKind::Ref);
            } else {
                session.disconnect(self.as_cap, CapKind::Ref);
            }
        }
        drop_ref(self.door.0 as u64);
        if let Some(frame) = self.buffer.take() {
            unmap(self.as_cap, BUFFER_VA, 4096 << BUFFER_ORDER);
            free_frame(frame);
        }
    }
}

impl Card for Remote {
    fn jacks(&self) -> u64 {
        self.jacks
    }

    fn write(&mut self, position: u64, period: &[Frame]) {
        let at = position as usize % (PERIODS * PERIOD) * FRAME_BYTES;
        assert!(at + period.len() * FRAME_BYTES <= PERIODS * PERIOD_BYTES);
        // SAFETY: inside the mapped buffer. The card reads it meanwhile,
        // but not this period: the core never overtakes it.
        unsafe {
            core::ptr::copy_nonoverlapping(period.as_ptr().cast::<u8>(), (BUFFER_VA as *mut u8).add(at), period.len() * FRAME_BYTES)
        };
    }

    fn fill(&mut self, position: u64) -> Result<u64, Lost> {
        // The sound must be in memory before the card hears of it.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let [played, _] = self.call(AUDIO_BACKEND_OP_FILL, position * FRAME_BYTES as u64, 0, VOID_CAP)?;
        Ok(played / FRAME_BYTES as u64)
    }
}

fn mint(frame: u64, rights: Rights) -> Option<u64> {
    nomad::cap::cap_mint(nomad::caps::handle_of(frame), nomad::caps::kind_of(frame), rights, 0).ok().map(|h| h as u64)
}

fn map(as_cap: CapHandle, frame: u64, va: u64) -> bool {
    let (handle, kind) = (nomad::caps::handle_of(frame), nomad::caps::kind_of(frame));
    nomad::mem::mem_map(handle, kind, as_cap, CapKind::Ref, va as usize, Rights::READ.union(Rights::WRITE)).ok().is_some()
}

fn unmap(as_cap: CapHandle, va: u64, bytes: usize) {
    let _ = nomad::mem::mem_unmap_kind(as_cap, CapKind::Ref, va as usize, bytes);
}

/// The server's end of a program's ring.
struct ProgramRing {
    ring: Ring,
    slot: usize,
}

impl Source for ProgramRing {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Corrupt> {
        self.ring.read_into(out).map_err(|_| Corrupt)
    }
    fn waiting(&self) -> usize {
        self.ring.pending().unwrap_or(RING_BYTES)
    }
    fn is_closed(&self) -> bool {
        self.ring.is_closed()
    }
    fn wants_space(&mut self) -> bool {
        self.ring.take_space_request()
    }
}

struct Machine {
    auth: Authority,
    clock: Clock,
    /// Which ring slots are taken.
    slots: Vec<bool>,
    /// No search before this time.
    next_search: usize,
}

impl Machine {
    fn dev(&self, deadline: usize) -> Option<ClientSession> {
        ClientSession::connect_conveyed_with_progress(
            nomad::caps::handle_of(self.auth.dev),
            nomad::caps::kind_of(self.auth.dev),
            nomad::caps::handle_of(self.auth.pool),
            self.auth.as_cap,
            DEV_RING_VA,
            self.clock.until(deadline),
        )
        .ok()
    }

    /// Claims the sound card `index` of the catalog. `Err(true)`: there
    /// is none. `Err(false)`: this one cannot be used now.
    fn claim(&self, dev: &mut ClientSession, index: u64, deadline: usize) -> Result<Remote, bool> {
        let request = devabi::Request {
            opcode: devabi::DEV_OP_CLAIM_CLASS,
            tag: 0,
            key: devabi::dev_class_key(devabi::DEV_CLASS_AUDIO, 1),
            aux: devabi::dev_selector(devabi::DEV_SEL_INDEX, index),
            fs_cap: VOID_CAP,
        };
        let (mut data, mut caps) = ([0; 4], [VOID_CAP; 4]);
        request.encode(&mut data, &mut caps);
        let (data, caps) = exchange(dev, data, caps, self.clock.until(deadline)).map_err(|_| true)?;
        let reply = devabi::Reply::decode(&data, &caps);
        caps.into_iter().filter(|&c| c != reply.out_cap).for_each(drop_ref);
        if reply.status != devabi::DEV_OK || reply.out_cap == VOID_CAP {
            return Err(reply.status == devabi::DEV_E_NO_INSTANCE);
        }
        let door = CapHandle(reply.out_cap as usize);
        let session = ClientSession::connect_conveyed_with_progress(
            door,
            CapKind::Ref,
            nomad::caps::handle_of(self.auth.pool),
            self.auth.as_cap,
            CARD_RING_VA,
            self.clock.until(deadline),
        );
        let Ok(session) = session else {
            // A driver without a connected output has ended by itself.
            drop_ref(reply.out_cap);
            return Err(false);
        };
        let mut card = Remote {
            session: Some(session),
            door,
            as_cap: self.auth.as_cap,
            clock: self.clock,
            jacks: 0,
            buffer: None,
        };
        match card.prepare(&self.auth) {
            Ok(()) => Ok(card),
            Err(Lost) => {
                card.close();
                Err(false)
            }
        }
    }
}

impl World for Machine {
    type Ring = ProgramRing;
    type Card = Remote;

    fn open_card(&mut self) -> Option<Remote> {
        /// More sound cards than a machine has.
        const CARDS_MAX: u64 = 8;
        if now() < self.next_search {
            return None;
        }
        let deadline = self.clock.after(CLAIM_SECONDS);
        let card = self.dev(deadline).and_then(|mut dev| {
            let mut found = None;
            for index in 0..CARDS_MAX {
                match self.claim(&mut dev, index, deadline) {
                    Ok(card) => {
                        found = Some(card);
                        break;
                    }
                    Err(true) => break,
                    Err(false) => {}
                }
            }
            dev.disconnect(self.auth.as_cap, CapKind::Ref);
            found
        });
        nomad::log::log(if card.is_some() { b"srv-audio: a card" } else { b"srv-audio: no card" });
        if card.is_none() {
            self.next_search = self.clock.after(SEARCH_PAUSE_SECONDS);
        }
        card
    }

    fn drop_card(&mut self, card: Remote) {
        nomad::log::log(b"srv-audio: the card is lost");
        card.close();
    }

    fn open_ring(&mut self, frame: u64) -> Option<ProgramRing> {
        let slot = self.slots.iter().position(|taken| !taken).unwrap_or(self.slots.len());
        let va = RINGS_VA + (slot * RING_BYTES) as u64;
        // Pinned: the program may die or take the frame back at any moment.
        // Exactly the slot's pages: a smaller frame is refused.
        let mapped = nomad::mem::mem_map_range_pinned(
            nomad::caps::handle_of(frame),
            nomad::caps::kind_of(frame),
            self.auth.as_cap,
            CapKind::Ref,
            va as usize,
            Rights::READ.union(Rights::WRITE),
            0,
            RING_BYTES / 4096,
        );
        // The mapping is all this server needs.
        drop_ref(frame);
        mapped.ok()?;
        // SAFETY: a mapping of RING_BYTES, page aligned, kept until
        // close_ring. The program writes there too: Ring expects that.
        let Ok(ring) = (unsafe { EventFrame::init(va as *mut u8, RING_BYTES, RING_ORDER as u32) }) else {
            unmap(self.auth.as_cap, va, RING_BYTES);
            return None;
        };
        if slot == self.slots.len() {
            self.slots.push(true);
        } else {
            self.slots[slot] = true;
        }
        Some(ProgramRing { ring: ring.ring(), slot })
    }

    fn close_ring(&mut self, ring: ProgramRing) {
        self.slots[ring.slot] = false;
        unmap(self.auth.as_cap, RINGS_VA + (ring.slot * RING_BYTES) as u64, RING_BYTES);
    }

    fn wake(&mut self, lane: u64, word: u64) -> bool {
        use nomad::SysResult;
        match nomad::ipc::ipc_try_send(nomad::caps::handle_of(lane), nomad::caps::kind_of(lane), word as usize) {
            SysResult::Ok(_) | SysResult::Err(nomad::abi::code::IPC_WOULD_BLOCK) => true,
            SysResult::Err(_) => false,
        }
    }

    fn drop_cap(&mut self, cap: u64) {
        drop_ref(cap);
    }
}

struct SoundHandler(Sound<Machine>);

impl Handler for SoundHandler {
    fn request(&mut self, _badge: u64, _data: [u64; 4], caps: [u64; 4]) -> Reply {
        // Every request comes with its connection, below.
        caps.into_iter().for_each(drop_ref);
        Reply::err(audioabi::AUDIO_E_BAD_OPCODE)
    }

    fn request_token(&mut self, token: ReplyToken, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        Reply::ok(self.0.serve(token.conn(), data, caps))
    }

    fn notify(&mut self, _badge: u64, _data: [u64; 4], caps: [u64; 4]) {
        caps.into_iter().for_each(drop_ref);
    }

    /// The driver's wake word. A program can send one too: it costs one
    /// look at the card.
    fn irq(&mut self, line: u64) {
        match line {
            AUDIO_BACKEND_WAKE_LOST => self.0.lose(),
            _ => self.0.pump(),
        }
    }

    fn connection_closed(&mut self, conn: u64, _principal: u64) {
        self.0.leave(conn);
    }

    /// A killed program says no BYE, and its sound must not go on.
    fn sweep_on_connect(&self, _principal: u64) -> bool {
        true
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    // SAFETY: the loader mapped the tranche page before TASK_START.
    if !unsafe { libmalloc::global::init_from_tranche(arg0) } {
        nomad::task::task_exit(3);
    }
    let (Some(auth), Some(clock)) = (authority(arg0), Clock::new()) else {
        nomad::log::log(b"srv-audio: tranche incomplete");
        nomad::task::task_exit(1);
    };
    let machine = Machine { auth, clock, slots: Vec::new(), next_search: 0 };
    let mut handler = SoundHandler(Sound::new(machine));
    let end = match ServerLoop::bind_conveyed(auth.doorbell, auth.as_cap) {
        Ok(mut server) => server.run(&mut handler),
        Err(e) => e,
    };
    nomad::log::log(b"srv-audio: loop ended");
    nomad::task::task_exit(match end {
        LoopError::Kernel(c) => 0x100 + c as usize,
        LoopError::Window(_) => 0x200,
        LoopError::Protocol => 0x201,
        LoopError::Closed => 0x202,
    })
}
