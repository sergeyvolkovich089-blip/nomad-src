//! An in-process model of the kernel's channel and frame objects.
//!
//! [`HostKernel`] is shared by every [`HostLink`] of a test, the way the
//! real kernel is shared by processes. Each link has its own handle
//! table (so a cap that was not conveyed is simply not there), channels
//! are bounded queues of `(word, badge, cap)`, and a frame is a heap
//! buffer that every mapping sees at the same address. It exists so the
//! client and server halves can be tested together on the host, and so
//! a compositor can be developed without booting nomad.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use super::{Convey, Envelope, Link, LinkError, Mapped};
use nomad::caps::Cap;

/// Channel capacity (the kernel allows 2..=4096; small to exercise
/// back-pressure).
pub const HOST_CHANNEL_CAPACITY: usize = 64;

#[derive(Clone, Copy, Debug)]
enum Obj {
    /// The receive end (the owner).
    Channel(usize),
    /// A send-only reference with its badge.
    Sender(usize, u64),
    /// A frame: its index in `frames`.
    Frame(usize),
}

struct Channel {
    queue: VecDeque<(u64, u64, Option<Obj>)>,
    open: bool,
}

struct Frame {
    base: *mut u8,
    pages: usize,
}

#[derive(Default)]
struct State {
    channels: Vec<Channel>,
    frames: Vec<Frame>,
    /// Per-link handle tables.
    tables: Vec<BTreeMap<u64, Obj>>,
    next_handle: u64,
    /// Kernel messages sent (tests check doorbell suppression).
    sends: usize,
}

/// What runs when a blocking receive finds its channel empty: the other
/// "process" of a single-threaded test (see [`HostKernel::set_idle`]).
type Idle = Box<dyn FnMut()>;

/// The shared host "kernel".
#[derive(Clone, Default)]
pub struct HostKernel(Rc<RefCell<State>>, Rc<RefCell<Option<Idle>>>);

impl HostKernel {
    pub fn new() -> Self {
        Self::default()
    }

    /// A new "process": a link with an empty handle table.
    pub fn link(&self) -> HostLink {
        let mut s = self.0.borrow_mut();
        s.tables.push(BTreeMap::new());
        HostLink { k: self.clone(), pid: s.tables.len() - 1 }
    }

    /// Sets what a blocking receive on an empty channel runs before it
    /// gives up: typically one non-blocking dispatch of the peer, so a
    /// client and a server can share the test's thread. Without it (or
    /// if the peer sent nothing) such a receive is a deadlock and
    /// panics.
    pub fn set_idle(&self, idle: Option<Box<dyn FnMut()>>) {
        *self.1.borrow_mut() = idle;
    }

    /// Runs the idle hook once; false if there is none (or it is
    /// already running: a nested wait has nobody left to run).
    fn run_idle(&self) -> bool {
        let Ok(mut slot) = self.1.try_borrow_mut() else { return false };
        let Some(mut f) = slot.take() else { return false };
        drop(slot);
        f();
        let mut slot = self.1.borrow_mut();
        if slot.is_none() {
            *slot = Some(f);
        }
        true
    }

    /// Kernel messages sent so far.
    pub fn sends(&self) -> usize {
        self.0.borrow().sends
    }

    /// Hands `cap` from `from` to `to` (what a spawner does with the
    /// tranche): the cap leaves `from` and lands in `to` as a reference.
    pub fn give(&self, from: &HostLink, cap: Cap, to: &HostLink) -> Cap {
        let mut s = self.0.borrow_mut();
        let obj = s.tables[from.pid].remove(&cap.handle().0.try_into().unwrap()).expect("give: no such cap");
        let h = Self::insert(&mut s, to.pid, obj);
        Cap::reference(h as usize)
    }

    fn insert(s: &mut State, pid: usize, obj: Obj) -> u64 {
        s.next_handle += 1;
        let h = s.next_handle;
        s.tables[pid].insert(h, obj);
        h
    }
}

/// One process's view of the host kernel.
pub struct HostLink {
    k: HostKernel,
    pid: usize,
}

impl HostLink {
    fn obj(&self, cap: Cap) -> Result<Obj, LinkError> {
        let s = self.k.0.borrow();
        s.tables[self.pid].get(&(cap.handle().0 as u64)).copied().ok_or(LinkError::Kernel(1))
    }

    /// How many handles this process holds (leak checks).
    pub fn handle_count(&self) -> usize {
        self.k.0.borrow().tables[self.pid].len()
    }

    /// Reads bytes of a frame this process holds (tests).
    pub fn frame_bytes(&self, cap: Cap) -> Vec<u8> {
        let Ok(Obj::Frame(i)) = self.obj(cap) else { panic!("not a frame") };
        let s = self.k.0.borrow();
        let f = &s.frames[i];
        // SAFETY: the frame buffer is leaked and lives for the process.
        unsafe { core::slice::from_raw_parts(f.base, f.pages * 4096) }.to_vec()
    }
}

impl Link for HostLink {
    fn try_send(&mut self, door: Cap, word: u64, cap: Option<(Cap, Convey)>) -> Result<(), LinkError> {
        let Obj::Sender(chan, badge) = self.obj(door)? else { return Err(LinkError::Kernel(2)) };
        let carried = match cap {
            Some((c, _)) => Some(self.obj(c)?),
            None => None,
        };
        let mut s = self.k.0.borrow_mut();
        let ch = &mut s.channels[chan];
        if !ch.open {
            return Err(LinkError::Closed);
        }
        if ch.queue.len() >= HOST_CHANNEL_CAPACITY {
            return Err(LinkError::WouldBlock);
        }
        ch.queue.push_back((word, badge, carried));
        s.sends += 1;
        if let Some((c, Convey::Move)) = cap {
            s.tables[self.pid].remove(&(c.handle().0 as u64));
        }
        Ok(())
    }

    fn send(&mut self, door: Cap, word: u64, cap: Option<(Cap, Convey)>) -> Result<(), LinkError> {
        let r = self.try_send(door, word, cap);
        assert!(r != Err(LinkError::WouldBlock), "host link: blocking send on a full channel would deadlock");
        r
    }

    fn recv(&mut self, inbox: Cap, block: bool) -> Result<Option<Envelope>, LinkError> {
        let Obj::Channel(chan) = self.obj(inbox)? else { return Err(LinkError::Kernel(3)) };
        if block && self.k.0.borrow().channels[chan].queue.is_empty() {
            self.k.run_idle();
        }
        let mut s = self.k.0.borrow_mut();
        let Some((word, badge, obj)) = s.channels[chan].queue.pop_front() else {
            // A single-threaded test cannot block: an empty blocking
            // receive is a deadlock in the test's choreography.
            assert!(!block, "host link: blocking receive on an empty channel would deadlock");
            return Ok(None);
        };
        let cap = obj.map(|o| Cap::reference(HostKernel::insert(&mut s, self.pid, o) as usize));
        Ok(Some(Envelope { word, badge, cap }))
    }

    fn create_channel(&mut self) -> Result<Cap, LinkError> {
        let mut s = self.k.0.borrow_mut();
        s.channels.push(Channel { queue: VecDeque::new(), open: true });
        let idx = s.channels.len() - 1;
        let h = HostKernel::insert(&mut s, self.pid, Obj::Channel(idx));
        Ok(Cap::owned(h as usize))
    }

    fn mint_sender(&mut self, chan: Cap, badge: u64) -> Result<Cap, LinkError> {
        let idx = match self.obj(chan)? {
            Obj::Channel(i) => i,
            Obj::Sender(i, _) => i,
            Obj::Frame(_) => return Err(LinkError::Kernel(4)),
        };
        let mut s = self.k.0.borrow_mut();
        let h = HostKernel::insert(&mut s, self.pid, Obj::Sender(idx, badge));
        Ok(Cap::reference(h as usize))
    }

    fn alloc_frame(&mut self, order: usize) -> Result<Cap, LinkError> {
        let pages = 1usize << order;
        let words: Box<[u64]> = vec![0u64; pages * 512 + 8].into_boxed_slice();
        let p = Box::leak(words).as_mut_ptr() as usize;
        let base = ((p + 63) & !63) as *mut u8;
        let mut s = self.k.0.borrow_mut();
        s.frames.push(Frame { base, pages });
        let idx = s.frames.len() - 1;
        let h = HostKernel::insert(&mut s, self.pid, Obj::Frame(idx));
        Ok(Cap::owned(h as usize))
    }

    fn frame_pages(&mut self, frame: Cap) -> Result<usize, LinkError> {
        let Obj::Frame(i) = self.obj(frame)? else { return Err(LinkError::Kernel(5)) };
        Ok(self.k.0.borrow().frames[i].pages)
    }

    fn map(&mut self, frame: Cap, pages: usize, _writable: bool) -> Result<Mapped, LinkError> {
        let Obj::Frame(i) = self.obj(frame)? else { return Err(LinkError::Kernel(5)) };
        let s = self.k.0.borrow();
        let f = &s.frames[i];
        if pages != f.pages {
            return Err(LinkError::Kernel(6));
        }
        Ok(Mapped { base: f.base, len: pages * 4096 })
    }

    fn unmap(&mut self, _m: Mapped) {}

    fn release(&mut self, cap: Cap) {
        let mut s = self.k.0.borrow_mut();
        if let Some(Obj::Channel(i)) = s.tables[self.pid].remove(&(cap.handle().0 as u64)) {
            // The receive end is gone: senders see Closed.
            s.channels[i].open = false;
        }
    }
}
