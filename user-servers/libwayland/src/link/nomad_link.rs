//! [`Link`] on the nomad kernel's syscalls.
//!
//! * sends: `IPC_TRY_SEND` (with cap-in-message `COPY`/`TRANSFER`);
//! * receives: `IPC_RECV` / `IPC_TRY_RECV` with a one-slot cap buffer;
//! * channels: `IPC_CHANNEL_CREATE`, senders: `CAP_MINT` (WRITE|TRANSFER
//!   plus the badge);
//! * frames: `MEM_ALLOC` from the process pool, `MEM_MAP`/`MEM_UNMAP` in
//!   this process's address space at addresses from a [`VaArena`];
//! * the frame's real size: `CAP_INFO` — for a frame range the kernel
//!   reports the page count in bits 32.. of the status word.
//!
//! The library never trusts a page count a peer announces: mapping a
//! frame first asks the kernel how big it really is, because `MEM_MAP`
//! maps the whole range and a lie would map over neighbouring windows.

use alloc::vec::Vec;

use super::{Convey, Envelope, Link, LinkError, Mapped};
use nomad::SysResult;
use nomad::abi::{CapKind, code};
use nomad::cap::{self, CapHandle, Rights};
use nomad::caps::Cap;
use nomad::{ipc, mem};

/// A first-fit allocator of virtual windows inside `[base, ceiling)`.
pub struct VaArena {
    frontier: usize,
    ceiling: usize,
    free: Vec<(usize, usize)>,
}

impl VaArena {
    /// An arena over `[base, ceiling)` (page aligned).
    pub fn new(base: usize, ceiling: usize) -> Self {
        VaArena { frontier: base, ceiling, free: Vec::new() }
    }

    /// Reserve `len` bytes (page multiple), leaving one guard page after.
    pub fn take(&mut self, len: usize) -> Option<usize> {
        let span = len + 4096;
        if let Some(i) = self.free.iter().position(|&(_, l)| l >= span) {
            let (va, l) = self.free[i];
            if l == span {
                self.free.swap_remove(i);
            } else {
                self.free[i] = (va + span, l - span);
            }
            return Some(va);
        }
        let va = self.frontier;
        let end = va.checked_add(span)?;
        if end > self.ceiling {
            return None;
        }
        self.frontier = end;
        Some(va)
    }

    /// Return a window from [`VaArena::take`].
    pub fn give_back(&mut self, va: usize, len: usize) {
        self.free.push((va, len + 4096));
    }
}

/// The real link.
pub struct NomadLink {
    /// The memory pool frames come from, and its kind.
    pub pool: Cap,
    /// This process's own address-space cap.
    pub aspace: Cap,
    /// Where windows go.
    pub arena: VaArena,
    /// Kernel channel capacity for new channels (power of two).
    pub channel_capacity: usize,
    /// The sleep handle timed receives park on, and the channel it is
    /// bound to (`IPC_CHANNEL_NOTIFY`); made on the first timed wait.
    waiter: Option<(CapHandle, Cap)>,
    /// The receiver and its separate mint authority for a boot channel.
    listener_mint: Option<(Cap, Cap)>,
}

/// `CAP_INFO` status bit where a frame range's page count starts.
pub const FRAME_PAGES_SHIFT: u32 = 32;

fn err(code: u32) -> LinkError {
    match code {
        code::IPC_WOULD_BLOCK => LinkError::WouldBlock,
        code::IPC_CLOSED => LinkError::Closed,
        c => LinkError::Kernel(c),
    }
}

fn ok(r: SysResult) -> Result<usize, LinkError> {
    match r {
        SysResult::Ok(v) => Ok(v),
        SysResult::Err(c) => Err(err(c)),
    }
}

impl NomadLink {
    /// The sleep handle bound to `inbox` (one channel per link: a
    /// display or a server owns exactly one inbox).
    fn waiter_for(&mut self, inbox: Cap) -> Result<CapHandle, LinkError> {
        if let Some((sync, bound)) = self.waiter {
            if bound == inbox {
                return Ok(sync);
            }
            let _ = ipc::ipc_channel_unnotify(bound.handle(), bound.kind());
            let _ = cap::cap_destroy_owned(sync);
            self.waiter = None;
        }
        let sync = CapHandle(ok(nomad::sleep::sleep_handle_create())?);
        if let Err(e) = ok(ipc::ipc_channel_notify(inbox.handle(), inbox.kind(), sync, CapKind::Owned, 1)) {
            let _ = cap::cap_destroy_owned(sync);
            return Err(e);
        }
        self.waiter = Some((sync, inbox));
        Ok(sync)
    }

    pub fn new(pool: Cap, aspace: Cap, arena: VaArena) -> Self {
        NomadLink { pool, aspace, arena, channel_capacity: 256, waiter: None, listener_mint: None }
    }

    /// Associates a boot listener with the mint authority for the same channel.
    pub fn with_listener_mint(mut self, listener: Cap, mint: Cap) -> Self {
        self.listener_mint = Some((listener, mint));
        self
    }
}

impl Link for NomadLink {
    fn try_send(&mut self, door: Cap, word: u64, cap: Option<(Cap, Convey)>) -> Result<(), LinkError> {
        let r = match cap {
            None => ipc::ipc_try_send(door.handle(), door.kind(), word as usize),
            Some((c, how)) => ipc::ipc_try_send_cap(
                door.handle(),
                door.kind(),
                word as usize,
                c.handle(),
                c.kind(),
                how == Convey::Copy,
            ),
        };
        ok(r).map(|_| ())
    }

    fn send(&mut self, door: Cap, word: u64, cap: Option<(Cap, Convey)>) -> Result<(), LinkError> {
        let r = match cap {
            None => ipc::ipc_send(door.handle(), door.kind(), word as usize),
            Some((c, how)) => ipc::ipc_send_cap(
                door.handle(),
                door.kind(),
                word as usize,
                c.handle(),
                c.kind(),
                how == Convey::Copy,
            ),
        };
        ok(r).map(|_| ())
    }

    fn recv(&mut self, inbox: Cap, block: bool) -> Result<Option<Envelope>, LinkError> {
        // [count, handle]: one cap per kernel message.
        let mut buf = [0usize; 2];
        let (r, badge) = if block {
            ipc::ipc_recv_buf(inbox.handle(), inbox.kind(), buf.as_mut_ptr() as usize, buf.len())
        } else {
            ipc::ipc_try_recv_buf(inbox.handle(), inbox.kind(), buf.as_mut_ptr() as usize, buf.len())
        };
        let word = match r {
            SysResult::Ok(v) => v as u64,
            SysResult::Err(code::IPC_WOULD_BLOCK) if !block => return Ok(None),
            SysResult::Err(c) => return Err(err(c)),
        };
        let cap = (buf[0] >= 1).then(|| Cap::reference(buf[1]));
        Ok(Some(Envelope { word, badge, cap }))
    }

    fn recv_until(&mut self, inbox: Cap, timeout_ms: Option<u32>) -> Result<Option<Envelope>, LinkError> {
        let ms = match timeout_ms {
            None => return self.recv(inbox, true),
            Some(ms) => ms,
        };
        if let Some(env) = self.recv(inbox, false)? {
            return Ok(Some(env));
        }
        if ms == 0 {
            return Ok(None);
        }
        let sync = self.waiter_for(inbox)?;
        let freq = ok(nomad::time::time_freq())? as u64;
        let now = ok(nomad::time::time_now())? as u64;
        let deadline = now.saturating_add(freq / 1000 * ms as u64);
        // A delivery (or the channel's close) wakes the handle; the bit
        // only says "look", so the answer is the try-receive below.
        let _ = nomad::sleep::sleep_wait_until(sync, CapKind::Owned, deadline as usize);
        self.recv(inbox, false)
    }

    fn create_channel(&mut self) -> Result<Cap, LinkError> {
        ok(ipc::ipc_channel_create(self.channel_capacity)).map(Cap::owned)
    }

    fn mint_sender(&mut self, chan: Cap, badge: u64) -> Result<Cap, LinkError> {
        let source = match self.listener_mint {
            Some((listener, mint)) if listener == chan => mint,
            _ => chan,
        };
        let rights = Rights::WRITE.union(Rights::TRANSFER);
        ok(cap::cap_mint(source.handle(), source.kind(), rights, badge as usize)).map(Cap::reference)
    }

    fn alloc_frame(&mut self, order: usize) -> Result<Cap, LinkError> {
        ok(mem::mem_alloc_kind(self.pool.handle(), self.pool.kind(), order)).map(Cap::owned)
    }

    fn frame_pages(&mut self, frame: Cap) -> Result<usize, LinkError> {
        let mut buf = [0u8; 32];
        ok(cap::cap_info(frame.handle(), frame.kind(), buf.as_mut_ptr() as usize, buf.len()))?;
        let info = cap::parse_cap_info(&buf);
        if info.object_type != cap::kobj::FRAME_RANGE as u64 {
            return Err(LinkError::Kernel(code::BAD_ARGUMENT));
        }
        let pages = (info.status >> FRAME_PAGES_SHIFT) as usize;
        if pages == 0 {
            // A kernel without the frame-size report.
            return Err(LinkError::Kernel(code::BAD_ARGUMENT));
        }
        Ok(pages)
    }

    fn map(&mut self, frame: Cap, pages: usize, writable: bool) -> Result<Mapped, LinkError> {
        let len = pages.checked_mul(4096).ok_or(LinkError::Kernel(code::BAD_ARGUMENT))?;
        let va = self.arena.take(len).ok_or(LinkError::Kernel(code::BAD_ARGUMENT))?;
        let rights = if writable { Rights::READ.union(Rights::WRITE) } else { Rights::READ };
        // Pinned: a peer's frame (the connection frame, a wl_shm pool)
        // may be revoked by its owner at any time; the pages must stay
        // until we unmap them, or the next read is a fault.
        if let Err(e) = ok(mem::mem_map_pinned(frame.handle(), frame.kind(), self.aspace.handle(), self.aspace.kind(), va, rights)) {
            self.arena.give_back(va, len);
            return Err(e);
        }
        Ok(Mapped { base: va as *mut u8, len })
    }

    fn unmap(&mut self, m: Mapped) {
        let va = m.base as usize;
        let _ = mem::mem_unmap_kind(self.aspace.handle(), self.aspace.kind(), va, m.len);
        self.arena.give_back(va, m.len);
    }

    fn release(&mut self, c: Cap) {
        let h: CapHandle = c.handle();
        let _ = match c.kind() {
            CapKind::Owned => cap::cap_destroy_owned(h),
            CapKind::Ref => cap::cap_destroy(h),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arena_reuses_and_guards() {
        let mut a = VaArena::new(0x1000_0000, 0x1001_0000);
        let x = a.take(0x2000).unwrap();
        let y = a.take(0x1000).unwrap();
        assert_eq!(y, x + 0x3000, "one guard page between windows");
        a.give_back(x, 0x2000);
        assert_eq!(a.take(0x1000), Some(x));
        assert!(a.take(0x10_0000).is_none());
    }
}
