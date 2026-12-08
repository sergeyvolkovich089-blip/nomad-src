//! The real adapters (the nomad target): a session conversation as the
//! [`Channel`], one pool page as the stream [`Buffer`], and the
//! process environment they draw from.

use crate::catalog::{Catalog, Select};
use crate::clock::{Clock, Power};
use crate::stream::{Buffer, Stream};
use crate::{Channel, ClockIface, Error, Interface, PowerIface, StreamIface, VOID};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::caps;
use nomad::session::ClientSession;
use nomad::{MsgRegs, SysResult};

/// The process's device environment: its pool, its own AS cap and a VA
/// span the device objects map their rings and buffers into (the
/// composition root picks one clear of its other windows). The span is
/// a bump frontier: device objects are long-lived, so spans are never
/// reclaimed.
pub struct Env {
    pub pool: u64,
    pub as_cap: u64,
    next_va: u64,
    end: u64,
}

impl Env {
    /// `pool`, `as_cap`: the tranche's `ROLE_POOL` and `ROLE_SELF_AS`
    /// (cap words). `[va_base, va_base + va_len)`: the device span.
    pub const fn new(pool: u64, as_cap: u64, va_base: u64, va_len: u64) -> Self {
        Self { pool, as_cap, next_va: va_base, end: va_base + va_len }
    }

    fn take(&mut self, len: u64) -> Result<u64, Error> {
        let va = self.next_va;
        let next = va.checked_add(len).ok_or(Error::NoMemory)?;
        if next > self.end {
            return Err(Error::NoMemory);
        }
        self.next_va = next;
        Ok(va)
    }
}

/// A session conversation with one service.
pub struct SessionChannel {
    session: ClientSession,
}

/// Connects a session to the service `cap` names (a claimed client cap
/// or a tranche door).
pub fn connect(env: &mut Env, cap: u64) -> Result<SessionChannel, Error> {
    let ring = env.take(0x2000)?;
    let session = ClientSession::connect_conveyed(
        caps::handle_of(cap),
        caps::kind_of(cap),
        caps::handle_of(env.pool),
        caps::handle_of(env.as_cap),
        ring as usize,
    )
    .map_err(|_| Error::Transport(0x100))?;
    Ok(SessionChannel { session })
}

impl Channel for SessionChannel {
    fn call(&mut self, data: [u64; 4], caps_out: [u64; 4]) -> Result<([u64; 4], [u64; 4]), Error> {
        let mut msg = MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&data);
        let mut train = [CapHandle(VOID as usize); 4];
        for (slot, c) in train.iter_mut().zip(caps_out) {
            if c != VOID {
                *slot = caps::handle_of(c);
            }
        }
        let mut reply = [CapHandle(VOID as usize); 4];
        match self.session.call(&mut msg, &train, &mut reply) {
            Ok(0) => {}
            Ok(r0) => return Err(Error::Transport(r0 as u64)),
            Err(_) => return Err(Error::Transport(0x101)),
        }
        let mut out = [0u64; 4];
        out.copy_from_slice(&msg.r[1..5]);
        Ok((out, reply.map(|h| h.0 as u64)))
    }
}

/// One pool page, mapped read-write in the caller's span: the stream's
/// data frame.
pub struct PageBuffer {
    /// The owned frame (a tagged cap word).
    frame: u64,
    va: u64,
}

impl PageBuffer {
    pub fn new(env: &mut Env) -> Result<Self, Error> {
        let frame = match nomad::mem::mem_alloc_kind(
            caps::handle_of(env.pool),
            caps::kind_of(env.pool),
            0,
        ) {
            SysResult::Ok(h) => caps::owned_word(h),
            SysResult::Err(_) => return Err(Error::NoMemory),
        };
        let va = env.take(4096)?;
        match nomad::mem::mem_map(
            caps::handle_of(frame),
            CapKind::Owned,
            caps::handle_of(env.as_cap),
            caps::kind_of(env.as_cap),
            va as usize,
            Rights::READ.union(Rights::WRITE),
        ) {
            SysResult::Ok(_) => Ok(Self { frame, va }),
            SysResult::Err(c) => Err(Error::Transport(c as u64)),
        }
    }
}

impl Buffer for PageBuffer {
    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: the page is mapped read-write at `va` for the
        // buffer's whole life, and only this object touches it.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, 4096) }
    }

    fn ride(&mut self) -> Result<u64, Error> {
        // A fresh transferable reference per request: the server maps
        // it, moves the bytes, and destroys it.
        match nomad::cap::cap_mint(
            caps::handle_of(self.frame),
            CapKind::Owned,
            Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => Ok(h as u64),
            SysResult::Err(c) => Err(Error::Transport(c as u64)),
        }
    }
}

/// The catalog over srv-dev's door (the tranche's `ROLE_SERVICE` with
/// `DEV_BRAND_SERVICE`).
pub fn catalog(env: &mut Env, dev_door: u64) -> Result<Catalog<SessionChannel>, Error> {
    Ok(Catalog::new(connect(env, dev_door)?))
}

/// A stream device object: claim, connect, and a buffer page.
pub fn open_stream(
    cat: &mut Catalog<SessionChannel>,
    env: &mut Env,
    select: Select<'_>,
) -> Result<Stream<SessionChannel, PageBuffer>, Error> {
    let claimed = cat.claim(StreamIface::CLASS, select)?;
    let ch = connect(env, claimed.cap)?;
    Ok(Stream::new(ch, PageBuffer::new(env)?))
}

/// A stream device object by name alone (`console`, `stream1`).
pub fn open_stream_name(
    cat: &mut Catalog<SessionChannel>,
    env: &mut Env,
    name: &str,
) -> Result<Stream<SessionChannel, PageBuffer>, Error> {
    let claimed = cat.open_name(name)?;
    let ch = connect(env, claimed.cap)?;
    Ok(Stream::new(ch, PageBuffer::new(env)?))
}

/// A wall-clock device object.
pub fn open_clock(
    cat: &mut Catalog<SessionChannel>,
    env: &mut Env,
    select: Select<'_>,
) -> Result<Clock<SessionChannel>, Error> {
    let claimed = cat.claim(ClockIface::CLASS, select)?;
    Ok(Clock::new(connect(env, claimed.cap)?))
}

/// A machine-power device object.
pub fn open_power(
    cat: &mut Catalog<SessionChannel>,
    env: &mut Env,
    select: Select<'_>,
) -> Result<Power<SessionChannel>, Error> {
    let claimed = cat.claim(PowerIface::CLASS, select)?;
    Ok(Power::new(connect(env, claimed.cap)?))
}
