//! Native byte pipes. srv-exec owns the frame and both wake channels;
//! local clones share one holding per end. No Unix descriptor table.
extern crate alloc as heap;
use self::heap::sync::Arc;
use crate::{exec, SysResult};
use nomad::host::OneOf;
use core::{sync::atomic::{AtomicBool, AtomicU64, Ordering}, time::Duration};
use nomad::{cap::{self, CapHandle, CapKind, Rights}, ipc, mem, sleep, time};
use pipeabi::ring::{Done, Fault, Ring};
use exec::wire as w;

const BASE: usize = 0x0000_4003_0000_0000;
const SPAN: usize = 4096 << pipeabi::PIPE_RING_ORDER;
pub(crate) static SLOTS: OneOf<AtomicU64> = OneOf::new(AtomicU64::new(0));

/// In the child of a fork: no pipe is mapped there.
pub(crate) fn reset_after_fork() { SLOTS.store(0, Ordering::Release); }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { Manager(exec::Error), Transport, Resources, Invalid, Broken }
impl From<exec::Error> for Error {
    fn from(e: exec::Error) -> Self { Self::Manager(e) }
}

struct Caps([CapHandle; 3]);
impl Drop for Caps {
    fn drop(&mut self) {
        for cap in self.0 { let _ = cap::cap_destroy(cap); }
    }
}
struct Mapping {
    id: u64,
    aspace: CapHandle,
    va: usize,
    caps: Caps,
}
impl Mapping {
    fn map(id: u64, caps: Caps) -> Result<Arc<Self>, Error> {
        let aspace = CapHandle(crate::tranche().and_then(|t| t.first(nomad::tranche::ROLE_SELF_AS))
            .ok_or(Error::Transport)?.handle as usize);
        let slot = loop {
            let old = SLOTS.load(Ordering::Acquire);
            let s = (!old).trailing_zeros() as usize;
            if s == 64 { return Err(Error::Resources); }
            if SLOTS.compare_exchange(old, old | 1 << s, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                break s;
            }
        };
        let va = BASE + slot * SPAN;
        if !matches!(mem::mem_map(caps.0[0], CapKind::Ref, aspace, CapKind::Ref, va,
                        Rights::READ.union(Rights::WRITE)), SysResult::Ok(_)) {
            SLOTS.fetch_and(!(1 << slot), Ordering::AcqRel);
            return Err(Error::Transport);
        }
        Ok(Arc::new(Self { id, aspace, va, caps }))
    }
    fn ring(&self) -> Ring {
        // Mapping remains alive via the endpoint's Arc.
        unsafe { Ring::new(self.va as *mut u8, SPAN) }
    }
}
impl Drop for Mapping {
    fn drop(&mut self) {
        let _ = mem::mem_unmap_kind(self.aspace, CapKind::Ref, self.va, SPAN);
        SLOTS.fetch_and(!(1 << ((self.va - BASE) / SPAN)), Ordering::AcqRel);
    }
}
struct End {
    map: Arc<Mapping>,
    direction: u64,
}
impl Drop for End {
    fn drop(&mut self) {
        let _ = exec::pipe_word(w::PM_OP_PIPE_CLOSE, self.map.id, self.direction);
    }
}
#[derive(Clone)]
pub struct Pipe(Arc<End>);
impl core::fmt::Debug for Pipe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pipe").field("id", &self.id()).field("read", &self.is_reader()).finish()
    }
}
impl Pipe {
    fn end(map: Arc<Mapping>, direction: u64) -> Self {
        Self(Arc::new(End { map, direction }))
    }
    pub fn id(&self) -> u64 { self.0.map.id }
    pub fn is_reader(&self) -> bool { self.0.direction == w::PM_PIPE_READ }
    /// What comes through it is shown in this program's window.
    pub(crate) fn set_shown(&self) { self.0.map.ring().set_shown() }
    /// How many bytes were written into it since it was made.
    pub(crate) fn written(&self) -> u64 { self.0.map.ring().written() }

    /// Adopt the exact, launcher-conveyed endpoint. A pipe ID in the
    /// context alone conveys no authority. Reuse an existing local
    /// mapping and end if stdout/stderr refer to the same pipe. A POSIX
    /// launcher may hand on the other end too.
    pub(crate) fn adopt(id: u64, read: bool, previous: &[Self]) -> Result<Self, Error> {
        let direction = if read { w::PM_PIPE_READ } else { w::PM_PIPE_WRITE };
        if let Some(p) = previous.iter().find(|p| p.id() == id && p.0.direction == direction) {
            return Ok(p.clone());
        }
        let t = crate::tranche().ok_or(Error::Transport)?;
        let mut raw = [None; 3];
        for e in t.all(pipeabi::PIPE_ROLE_FD_CAP).filter(|e| e.aux >> 8 == id && e.badge & direction != 0) {
            let slot = raw.get_mut((e.aux & 0xff) as usize).ok_or(Error::Invalid)?;
            slot.get_or_insert(CapHandle(e.handle as usize));
        }
        let [Some(frame), Some(data), Some(room)] = raw else { return Err(Error::Invalid); };
        let map = if let Some(p) = previous.iter().find(|p| p.id() == id) {
            p.0.map.clone()
        } else {
            Mapping::map(id, Caps([frame, data, room]))?
        };
        Ok(Self::end(map, direction))
    }

    /// `stop`: ends a wait with [`Error::Invalid`] once it is set and
    /// [`Pipe::nudge`] was called.
    fn transfer(
        &self, read: bool, stop: Option<&AtomicBool>, mut op: impl FnMut(Ring) -> Result<Done, Fault>,
    ) -> Result<usize, Error> {
        if read != self.is_reader() { return Err(Error::Invalid); }
        let m = &self.0.map;
        let to_wait = m.caps.0[if read { 1 } else { 2 }];
        let to_wake = m.caps.0[if read { 2 } else { 1 }];
        let ring = m.ring();
        let mut wait = None;
        loop {
            match op(ring) {
                Ok(done) => {
                    if done.ring {
                        let _ = ipc::ipc_try_send(to_wake, CapKind::Ref, pipeabi::PIPE_WAKE_WORD as usize);
                    }
                    return Ok(done.bytes);
                }
                Err(Fault::Broken) => return Err(Error::Broken),
                Err(Fault::Spoiled) => return Err(Error::Transport),
                Err(Fault::Busy) => {}
            }
            if read { ring.want_data(); } else { ring.want_room(); }
            if wait.is_none() {
                // The single-channel binding can be superseded by another
                // holder. A bounded recheck also covers lock contention.
                wait = Some(Wait::new(to_wait)?);
                // Recheck after registering interest and binding, before sleep.
                continue;
            }
            // Clear queued hints so future sends can ring the notification.
            for _ in 0..4 { if !matches!(ipc::ipc_try_recv(to_wait, CapKind::Ref).0, SysResult::Ok(_)) { break; } }
            if stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) { return Err(Error::Invalid); }
            // The condition was checked after setting wanted on the prior
            // iteration. The timeout covers any lost/shared notification.
            wait.as_ref().unwrap().park();
        }
    }
    pub fn read(&self, out: &mut [u8]) -> Result<usize, Error> {
        if out.is_empty() && self.is_reader() { return Ok(0); }
        self.transfer(true, None, |r| r.read(out, exec::id()))
    }
    /// [`Pipe::read`] that `stop` interrupts; what is there is read first.
    pub(crate) fn read_until(&self, stop: &AtomicBool, out: &mut [u8]) -> Result<usize, Error> {
        self.transfer(true, Some(stop), |r| r.read(out, exec::id()))
    }
    /// Lets who waits for this pipe's bytes look again.
    pub(crate) fn nudge(&self) {
        let _ = ipc::ipc_try_send(self.0.map.caps.0[1], CapKind::Ref, pipeabi::PIPE_WAKE_WORD as usize);
    }
    /// Writes it all, or answers what nobody reads any more.
    pub(crate) fn write_all<'a>(&self, mut bytes: &'a [u8]) -> Result<(), &'a [u8]> {
        while !bytes.is_empty() {
            match self.transfer(false, None, |r| r.write(bytes, exec::id())) {
                Ok(n) => bytes = &bytes[n..],
                Err(_) => return Err(bytes),
            }
        }
        Ok(())
    }
    pub fn write(&self, bytes: &[u8]) -> Result<usize, Error> {
        if bytes.is_empty() && !self.is_reader() { return Ok(0); }
        match self.transfer(false, None, |r| r.write(bytes, exec::id())) {
            // Whoever showed this program's words is gone.
            Err(Error::Broken) if self.0.map.ring().shown() => {
                crate::window::write(bytes);
                Ok(bytes.len())
            }
            done => done,
        }
    }
}
struct Wait(CapHandle);
impl Wait {
    fn new(ch: CapHandle) -> Result<Self, Error> {
        let SysResult::Ok(h) = sleep::sleep_handle_create() else { return Err(Error::Resources); };
        let w = Self(CapHandle(h));
        if !matches!(ipc::ipc_channel_notify(ch, CapKind::Ref, w.0, CapKind::Owned, 1), SysResult::Ok(_)) {
            return Err(Error::Transport);
        }
        Ok(w)
    }
    fn park(&self) {
        if let (SysResult::Ok(now), SysResult::Ok(freq)) = (time::time_now(), time::time_freq()) {
            let _ = sleep::sleep_wait_until(self.0, CapKind::Owned, now.saturating_add((freq / 50).max(1)));
        } else {
            crate::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Wait {
    fn drop(&mut self) { let _ = cap::cap_destroy_owned(self.0); }
}

pub fn pipe() -> Result<(Pipe, Pipe), Error> {
    let made = exec::pipe_word(w::PM_OP_PIPE_CREATE, 0, 0)?;
    let id = made.word0;
    let frame = CapHandle(made.word1 as usize);
    let result = match exec::pipe_word(w::PM_OP_PIPE_CAPS, id, 0) {
        Ok(c) => Mapping::map(id, Caps([frame, CapHandle(c.word0 as usize), CapHandle(c.word1 as usize)])),
        Err(e) => {
            let _ = cap::cap_destroy(frame);
            Err(e.into())
        }
    };
    match result {
        Ok(m) => Ok((Pipe::end(m.clone(), w::PM_PIPE_READ), Pipe::end(m, w::PM_PIPE_WRITE))),
        Err(e) => {
            let _ = exec::pipe_word(w::PM_OP_PIPE_CLOSE, id, w::PM_PIPE_READ | w::PM_PIPE_WRITE);
            Err(e)
        }
    }
}
