//! Native NSOCK client: TCP and UDP over IPv4 and names, by srv-net.
//! One session per process. A wait never holds the session: another
//! thread's sockets go on while one is silent.
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;

use nomad::cap::{self, CapHandle, CapKind, Rights};
use nomad::host::OneOf;
use nomad::session::ClientSession;
use nomad::tranche::{ROLE_SELF_AS, ROLE_SERVICE};
use nomad::wire::{MsgRegs, VOID_CAP};
use nomad::{SysResult, ipc, mem, sleep, time};
pub use netsockabi as wire;
use wire::{Reply, Request};

const RING_VA: usize = 0x0000_4004_0000_0000;
const SCRATCH_VA: usize = RING_VA + 0x10000;
const PAGE: usize = 4096;
const VOID: CapHandle = CapHandle(VOID_CAP as usize);
const EPHEMERAL: u16 = 49152;
const EPHEMERAL_COUNT: u64 = 16000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The program was not granted the network, or the system has none.
    Denied,
    /// srv-net does not answer.
    Transport,
    TimedOut,
    WouldBlock,
    /// The peer refused the connection or never answered.
    Refused,
    /// srv-net's own status (`wire::E_*`).
    Status(u64),
}

/// How long a call may wait for the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    No,
    Forever,
    For(Duration),
}

fn value(r: SysResult) -> Result<usize, Error> {
    match r {
        SysResult::Ok(v) => Ok(v),
        SysResult::Err(_) => Err(Error::Transport),
    }
}

pub(crate) struct Client {
    session: ClientSession,
    scratch: CapHandle,
    /// The session's generation the lane was registered with.
    generation: u32,
    /// srv-net sends a word here when a socket of ours changed.
    lane: Option<CapHandle>,
    /// What the lane rings, and the waits sleep on.
    bell: CapHandle,
    tag: u64,
}

impl Client {
    fn connect() -> Result<Self, Error> {
        let t = crate::tranche().ok_or(Error::Denied)?;
        // An app's badge carries its pid under NET_APP_TAG.
        let door = t
            .all(ROLE_SERVICE)
            .find(|e| wire::is_app_badge(e.badge))
            .ok_or(Error::Denied)?;
        let pool = CapHandle(t.heap_pool().ok_or(Error::Transport)?.handle as usize);
        let aspace = CapHandle(t.first(ROLE_SELF_AS).ok_or(Error::Transport)?.handle as usize);
        let bell = CapHandle(value(sleep::sleep_handle_create())?);
        let door = CapHandle(door.handle as usize);
        let Ok(session) = ClientSession::connect_conveyed(door, CapKind::Ref, pool, aspace, RING_VA) else {
            let _ = cap::cap_destroy_owned(bell);
            return Err(Error::Transport);
        };
        let rw = Rights::READ.union(Rights::WRITE);
        let scratch = value(mem::mem_alloc_kind(pool, CapKind::Ref, 0)).map(CapHandle).and_then(|frame| {
            value(mem::mem_map(frame, CapKind::Owned, aspace, CapKind::Ref, SCRATCH_VA, rw))
                .map(|_| frame)
                .inspect_err(|_| {
                    let _ = cap::cap_destroy_owned(frame);
                })
        });
        let scratch = match scratch {
            Ok(frame) => frame,
            Err(e) => {
                session.disconnect(aspace, CapKind::Ref);
                let _ = cap::cap_destroy_owned(bell);
                return Err(e);
            }
        };
        let mut c = Self { session, scratch, generation: 0, lane: None, bell, tag: 1 };
        c.generation = c.session.generation();
        c.lane = c.register();
        Ok(c)
    }

    /// Gives srv-net the lane to ring; without one the waits poll.
    fn register(&mut self) -> Option<CapHandle> {
        let lane = CapHandle(value(ipc::ipc_channel_create(2)).ok()?);
        let give = |c: &mut Self| -> Result<(), Error> {
            value(ipc::ipc_channel_notify(lane, CapKind::Owned, c.bell, CapKind::Owned, 1))?;
            let rights = Rights::WRITE.union(Rights::TRANSFER);
            let sender = CapHandle(value(cap::cap_mint(lane, CapKind::Owned, rights, 0))?);
            c.exchange(Request::set_wake(0), sender).map(|_| ())
        };
        if give(self).is_err() {
            drop_lane(lane);
            return None;
        }
        Some(lane)
    }

    /// One call. `cap` moves to srv-net, or is destroyed.
    fn exchange(&mut self, request: Request, cap: CapHandle) -> Result<Reply, Error> {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let mut msg = MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&[request.op, tag, request.a0, request.a1]);
        let mut reply_caps = [VOID; 4];
        if self.session.call(&mut msg, &[cap, VOID, VOID, VOID], &mut reply_caps).is_err() {
            if cap != VOID {
                let _ = cap::cap_destroy(cap);
            }
            return Err(Error::Transport);
        }
        for c in reply_caps {
            if c != VOID {
                let _ = cap::cap_destroy(c);
            }
        }
        let reply = Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]]);
        if reply.tag != tag {
            return Err(Error::Transport);
        }
        match reply.status {
            wire::NS_OK => Ok(reply),
            status => Err(Error::Status(status)),
        }
    }

    fn call(&mut self, request: Request, frame: bool) -> Result<Reply, Error> {
        let cap = if frame {
            let rights = Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER);
            CapHandle(value(cap::cap_mint(self.scratch, CapKind::Owned, rights, 0))?)
        } else {
            VOID
        };
        let reply = self.exchange(request, cap);
        if self.session.generation() != self.generation {
            // srv-net was started again: the lane and every socket went
            // with the old one.
            self.generation = self.session.generation();
            if let Some(old) = self.lane.take() {
                drop_lane(old);
            }
            self.lane = self.register();
        }
        reply
    }

    fn page(&mut self) -> &mut [u8] {
        // The session's own frame, used under its lock only.
        unsafe { core::slice::from_raw_parts_mut(SCRATCH_VA as *mut u8, PAGE) }
    }

    /// Emptied before a look at the socket, so the next word rings.
    fn quiet(&self) {
        if let Some(lane) = self.lane {
            while matches!(ipc::ipc_try_recv(lane, CapKind::Owned).0, SysResult::Ok(_)) {}
        }
    }
}

fn drop_lane(lane: CapHandle) {
    let _ = ipc::ipc_channel_close(lane, CapKind::Owned);
    let _ = cap::cap_destroy_owned(lane);
}

pub(crate) static CLIENT: OneOf<crate::lock::Lock<Option<Client>>> = OneOf::new(crate::lock::Lock::new(None));

fn with<T>(f: impl FnOnce(&mut Client) -> Result<T, Error>) -> Result<T, Error> {
    CLIENT.with(|slot| {
        // A failed connection is tried again: srv-net may come later.
        if slot.is_none() {
            *slot = Some(Client::connect()?);
        }
        f(slot.as_mut().unwrap())
    })
}

/// Threads inside [`until`].
pub(crate) static WAITERS: OneOf<AtomicUsize> = OneOf::new(AtomicUsize::new(0));

/// Asks `step` until it has an answer.
fn until<T>(wait: Wait, mut step: impl FnMut(&mut Client) -> Result<Option<T>, Error>) -> Result<T, Error> {
    struct Count;
    impl Drop for Count {
        fn drop(&mut self) {
            WAITERS.fetch_sub(1, Ordering::Relaxed);
        }
    }
    WAITERS.fetch_add(1, Ordering::Relaxed);
    let _count = Count;
    let deadline = match wait {
        Wait::No => None,
        Wait::Forever => Some(usize::MAX),
        Wait::For(d) => crate::futex::deadline(Some(d)),
    };
    loop {
        let (answer, bell) = with(|c| {
            c.quiet();
            Ok((step(c)?, c.lane.map(|_| c.bell)))
        })?;
        if let Some(answer) = answer {
            return Ok(answer);
        }
        let Some(deadline) = deadline else {
            return Err(Error::WouldBlock);
        };
        let (now, second) = (value(time::time_now())?, value(time::time_freq())?.max(1));
        if now >= deadline {
            return Err(Error::TimedOut);
        }
        // The bell wakes one of the waiting threads, which may take the
        // word meant for another: those look again by the clock.
        let nap = match bell {
            Some(_) if WAITERS.load(Ordering::Relaxed) == 1 => second / 4,
            Some(_) => second / 50,
            None => second / 100,
        };
        let wake = now.saturating_add(nap.max(1)).min(deadline);
        match bell {
            Some(bell) => {
                let _ = sleep::sleep_wait_until(bell, CapKind::Owned, wake);
            }
            None => crate::thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// `E_EMPTY` is srv-net's "not yet".
fn pending<T>(r: Result<T, Error>) -> Result<Option<T>, Error> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(Error::Status(wire::E_EMPTY)) => Ok(None),
        Err(e) => Err(e),
    }
}

fn pack(ip: [u8; 4]) -> u64 {
    wire::ip_pack(ip[0], ip[1], ip[2], ip[3])
}

/// The address and port of a reply's origin word.
fn origin(word: u64) -> ([u8; 4], u16) {
    let (a, b, c, d) = wire::ip_unpack(word);
    ([a, b, c, d], (word >> 32) as u16)
}

/// Opens from an ephemeral port, moving on while the port is taken.
fn from_free_port(mut open: impl FnMut(u16) -> Result<u64, Error>) -> Result<(u64, u16), Error> {
    let seed = nomad::random::u64().map_err(|_| Error::Transport)?;
    for step in 0..8u64 {
        let port = EPHEMERAL + (seed.wrapping_add(step * 1009) % EPHEMERAL_COUNT) as u16;
        match open(port) {
            Err(Error::Status(wire::E_IN_USE)) => {}
            other => return other.map(|id| (id, port)),
        }
    }
    Err(Error::Status(wire::E_IN_USE))
}

/// The address of `name` (srv-net's resolver, A records).
pub fn resolve(name: &str) -> Result<[u8; 4], Error> {
    if name.is_empty() || name.len() > wire::MAX_DNS_NAME as usize {
        return Err(Error::Status(wire::E_BAD_ARGS));
    }
    let query = with(|c| {
        c.page()[..name.len()].copy_from_slice(name.as_bytes());
        Ok(c.call(Request::dns_start(0, name.len() as u64), true)?.r0)
    })?;
    // srv-net gives a silent resolver up itself.
    let reply = until(Wait::Forever, |c| pending(c.call(Request::dns_poll(0, query), false)))?;
    Ok(origin(reply.r1).0)
}

/// A socket of srv-net, closed with the last owner. Shared by reference
/// between threads.
pub struct Socket {
    id: u64,
    generation: u32,
    closed: AtomicBool,
}

impl Socket {
    fn new(id: u64, generation: u32) -> Self {
        Self { id, generation, closed: AtomicBool::new(false) }
    }

    /// Runs `f` unless the socket is gone; ids of an srv-net started
    /// again must not name this one.
    fn on<T>(&self, c: &mut Client, f: impl FnOnce(&mut Client, u64) -> Result<T, Error>) -> Result<T, Error> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Status(wire::E_CLOSED));
        }
        if c.generation != self.generation {
            return Err(Error::Status(wire::E_BAD_HANDLE));
        }
        f(c, self.id)
    }

    /// A TCP connection, and its local port.
    pub fn dial(ip: [u8; 4], port: u16, wait: Wait) -> Result<(Self, u16), Error> {
        let (socket, local) = with(|c| {
            let open = |from| c.call(Request::stream_dial(0, pack(ip), port as u64, from as u64), false).map(|r| r.r0);
            let (id, local) = from_free_port(open)?;
            Ok((Self::new(id, c.generation), local))
        })?;
        until(wait, |c| {
            let r = socket.on(c, |c, id| c.call(Request::stream_state(0, id), false))?;
            match r.r0 {
                wire::STREAM_CONNECTING => Ok(None),
                wire::STREAM_ESTABLISHED => Ok(Some(())),
                // A peer that answered and hung up at once did connect.
                _ if r.r1 != 0 => Ok(Some(())),
                _ => Err(Error::Refused),
            }
        })?;
        Ok((socket, local))
    }

    /// A TCP door; port 0 takes a free one.
    pub fn listen(port: u16) -> Result<(Self, u16), Error> {
        Self::bind(port, Request::stream_listen)
    }

    /// A UDP socket; port 0 takes a free one.
    pub fn datagram(port: u16) -> Result<(Self, u16), Error> {
        Self::bind(port, Request::listen)
    }

    fn bind(port: u16, request: fn(u64, u64) -> Request) -> Result<(Self, u16), Error> {
        with(|c| {
            let mut open = |port: u16| c.call(request(0, port as u64), false).map(|r| r.r0);
            let (id, port) = if port == 0 { from_free_port(open)? } else { (open(port)?, port) };
            Ok((Self::new(id, c.generation), port))
        })
    }

    pub fn accept(&self, wait: Wait) -> Result<(Self, [u8; 4], u16), Error> {
        until(wait, |c| {
            let r = pending(self.on(c, |c, id| c.call(Request::stream_accept(0, id), false)))?;
            Ok(r.map(|r| {
                let (ip, port) = origin(r.r1);
                (Self::new(r.r0, c.generation), ip, port)
            }))
        })
    }

    /// Sends a part of `data`; at least a byte of it.
    pub fn send(&self, data: &[u8], wait: Wait) -> Result<usize, Error> {
        if data.is_empty() {
            return Ok(0);
        }
        let n = data.len().min(wire::MAX_STREAM as usize);
        until(wait, |c| {
            self.on(c, |c, id| {
                c.page()[..n].copy_from_slice(&data[..n]);
                let taken = c.call(Request::stream_send(0, id, n as u64), true)?.r0 as usize;
                // 0: the send buffer is full.
                Ok((taken != 0).then_some(taken.min(n)))
            })
        })
    }

    /// Received bytes; 0 at the end of the stream, or once this side
    /// closed it.
    pub fn recv(&self, out: &mut [u8], wait: Wait) -> Result<usize, Error> {
        if out.is_empty() {
            return Ok(0);
        }
        let room = out.len().min(wire::MAX_STREAM as usize);
        until(wait, |c| {
            if self.closed.load(Ordering::Acquire) {
                return Ok(Some(0));
            }
            let reply = pending(self.on(c, |c, id| c.call(Request::stream_recv(0, id, room as u64), true)))?;
            Ok(reply.map(|r| {
                let n = (r.r0 as usize).min(room);
                out[..n].copy_from_slice(&c.page()[..n]);
                n
            }))
        })
    }

    pub fn send_to(&self, data: &[u8], ip: [u8; 4], port: u16, wait: Wait) -> Result<usize, Error> {
        if data.len() > wire::MAX_DGRAM as usize {
            return Err(Error::Status(wire::E_TOO_LARGE));
        }
        until(wait, |c| {
            pending(self.on(c, |c, id| {
                c.page()[..data.len()].copy_from_slice(data);
                let to = pack(ip) | (port as u64) << 32;
                c.call(Request::send_to(0, id, data.len() as u64, to), true).map(|_| data.len())
            }))
        })
    }

    /// A datagram, cut to `out`, and its sender.
    pub fn recv_from(&self, out: &mut [u8], wait: Wait) -> Result<(usize, [u8; 4], u16), Error> {
        until(wait, |c| {
            let reply = pending(self.on(c, |c, id| c.call(Request::recv(0, id, PAGE as u64), true)))?;
            Ok(reply.map(|r| {
                let n = (r.r0 as usize).min(PAGE).min(out.len());
                out[..n].copy_from_slice(&c.page()[..n]);
                let (ip, port) = origin(r.r1);
                (n, ip, port)
            }))
        })
    }

    /// Closes both ways: what was sent still goes out, and a thread that
    /// waits in [`Self::recv`] sees the end.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = with(|c| {
            if c.generation == self.generation {
                let _ = c.call(Request::close(0, self.id), false);
            }
            Ok(())
        });
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.close();
    }
}

impl core::fmt::Debug for Socket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Socket").field("id", &self.id).finish()
    }
}
