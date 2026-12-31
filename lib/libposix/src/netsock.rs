//! Sockets over srv-net: UDP and TCP on IPv4. [`Socket`] is the open
//! file behind a descriptor; [`NetPlane`] is the seam to srv-net's
//! session (netsockabi), one method per wire word.
//!
//! Nothing waits here: an empty lane answers `EAGAIN`, and the C entry
//! points ask again unless the descriptor is `O_NONBLOCK` (ROADMAP B.4,
//! step 3).
//!
//! Absent: `AF_UNIX`, socket options beyond `SO_ERROR`, a half-close the
//! peer sees, and sockets handed to another process (ROADMAP B.3).

use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::stat::{S_IFSOCK, Stat};
use crate::table::OpenFile;
use core::cell::Cell;

/// `AF_INET` (musl: 2).
pub const AF_INET: i32 = 2;
/// `AF_UNSPEC` (musl: 0).
pub const AF_UNSPEC: i32 = 0;
/// `AF_UNIX` (musl: 1) — present in the vocabulary, refused in the
/// plane (the pipe ring is the pair word).
pub const AF_UNIX: i32 = 1;
/// `SOCK_DGRAM` (musl: 2).
pub const SOCK_DGRAM: i32 = 2;
/// `SOCK_STREAM` (musl: 1).
pub const SOCK_STREAM: i32 = 1;
/// `SOCK_NONBLOCK` (musl: 0o4000) — the socket() flag bit: the born
/// description carries `O_NONBLOCK` (B.2, 2026-12-12).
pub const SOCK_NONBLOCK: i32 = 0o4000;
/// `SOCK_CLOEXEC` (musl: 0o2000000) — the socket() flag bit: the born
/// descriptor rides the per-fd CLOEXEC set.
pub const SOCK_CLOEXEC: i32 = 0o2000000;

/// `EMSGSIZE` (musl: 90) — the datagram-size word's errno.
pub const EMSGSIZE: i32 = 90;
/// `EAFNOSUPPORT` (musl: 97).
pub const EAFNOSUPPORT: i32 = 97;
/// `ECONNREFUSED` (musl: 111) — the dial's refusal word.
pub const ECONNREFUSED: i32 = 111;
/// `EADDRINUSE` (musl: 112) — the listen's bind word.
pub const EADDRINUSE: i32 = 112;

/// The stream state's local row (the v3 wire's words, mirrored for
/// the connect probe).
pub mod stream_state {
    /// The handshake is in flight.
    pub const CONNECTING: u8 = 1;
    /// The lane is established.
    pub const ESTABLISHED: u8 = 2;
    /// The lane is closed.
    pub const CLOSED: u8 = 3;
}

/// musl's `struct sockaddr_in`, x86-64: 16 bytes exactly.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct SockaddrIn {
    pub sin_family: u16,
    /// The port, big-endian (the wire's own order).
    pub sin_port: u16,
    /// The address, big-endian (one u32).
    pub sin_addr: u32,
    pub sin_zero: [u8; 8],
}

impl SockaddrIn {
    /// The born (unspecified) row.
    pub const fn unspec() -> Self {
        SockaddrIn { sin_family: AF_INET as u16, sin_port: 0, sin_addr: 0, sin_zero: [0; 8] }
    }

    /// Builds a row from (octets, port) — both port and IPv4 address
    /// stored in network byte order (big-endian bytes in memory).
    pub const fn new(addr: [u8; 4], port: u16) -> Self {
        let sin_port = port.to_be();
        let sin_addr = u32::from_ne_bytes(addr);
        SockaddrIn {
            sin_family: AF_INET as u16,
            sin_port,
            sin_addr,
            sin_zero: [0; 8],
        }
    }

    /// The port in host order.
    pub const fn port(&self) -> u16 {
        u16::from_be(self.sin_port)
    }

    /// The four octets in network order (`a.b.c.d` -> `[a, b, c, d]`).
    pub const fn octets(&self) -> [u8; 4] {
        self.sin_addr.to_ne_bytes()
    }
}

/// musl's `struct addrinfo`, x86-64 (B.2, 2026-12-12) — the
/// getaddrinfo answer row. The Rust side allocates the chain (one
/// block per entry, the sockaddr its own block); freeaddrinfo walks
/// and frees it.
#[repr(C)]
pub struct AddrInfo {
    pub ai_flags: i32,
    pub ai_family: i32,
    pub ai_socktype: i32,
    pub ai_protocol: i32,
    pub ai_addrlen: u32,
    pub ai_addr: *mut SockaddrIn,
    pub ai_canonname: *mut u8,
    pub ai_next: *mut AddrInfo,
}

/// `AI_PASSIVE` (musl 0x01): a NULL node answers the any address.
pub const AI_PASSIVE: i32 = 0x01;
/// `AI_CANONNAME` (musl 0x02): the first entry carries the name.
pub const AI_CANONNAME: i32 = 0x02;
/// `AI_NUMERICHOST` (musl 0x04): the node must parse numerically.
pub const AI_NUMERICHOST: i32 = 0x04;
/// `AI_NUMERICSERV` (musl 0x400): the service must parse numerically.
pub const AI_NUMERICSERV: i32 = 0x400;

/// The getaddrinfo refusal row (musl's EAI_* — returned directly,
/// never through errno; EAI_SYSTEM rides errno alongside).
pub const EAI_BADFLAGS: i32 = -1;
pub const EAI_NONAME: i32 = -2;
pub const EAI_AGAIN: i32 = -3;
pub const EAI_FAIL: i32 = -4;
pub const EAI_FAMILY: i32 = -6;
pub const EAI_SOCKTYPE: i32 = -7;
pub const EAI_SERVICE: i32 = -8;
pub const EAI_MEMORY: i32 = -10;
pub const EAI_SYSTEM: i32 = -11;

/// The netsockabi plane, typed — one trait per wire word. The target
/// rides [`crate::real`]'s `RealNet` (one `ClientSession` over the
/// net door, brand `nsrv`); the host battery a fake. The v3 stream
/// words ride **default refusals** (`ENOSYS`) — a fake that never
/// grew the stream wing keeps the datagram battery whole.
pub trait NetPlane {
    /// `NS_OP_DIAL`: the aimed lane's server handle.
    fn dial(&mut self, src_port: u16, dst: [u8; 4], dst_port: u16) -> Result<u64, Errno>;

    /// `NS_OP_LISTEN`: the bound lane's server handle.
    fn listen(&mut self, port: u16) -> Result<u64, Errno>;

    /// `NS_OP_SEND`: the count the lane took.
    fn send(&mut self, handle: u64, data: &[u8]) -> Result<usize, Errno>;

    /// `NS_OP_SEND_TO`: the listen lane's aimed reply.
    fn send_to(
        &mut self,
        handle: u64,
        dst: [u8; 4],
        dst_port: u16,
        data: &[u8],
    ) -> Result<usize, Errno>;

    /// `NS_OP_RECV`: the datagram and its origin (empty → `EAGAIN`).
    fn recv(&mut self, handle: u64, out: &mut [u8]) -> Result<(usize, [u8; 4], u16), Errno>;

    /// `NS_OP_POLL`: readiness.
    fn poll(&mut self, handle: u64) -> Result<bool, Errno>;

    /// `NS_OP_CLOSE`.
    fn close(&mut self, handle: u64) -> Result<(), Errno>;

    // -- the v3 stream wing (TCP) — the default refusals keep the
    // datagram-only fakes whole.

    /// `NS_OP_STREAM_DIAL`: the TCP lane's server handle (the
    /// handshake rides the stack's own polls).
    fn stream_dial(
        &mut self,
        _src_port: u16,
        _dst: [u8; 4],
        _dst_port: u16,
    ) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// `NS_OP_STREAM_LISTEN`: the TCP door's server handle.
    fn stream_listen(&mut self, _port: u16) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// `NS_OP_STREAM_ACCEPT`: the accepted lane's server handle and
    /// the peer's address (`EAGAIN` — the C row's park slices — when
    /// nothing landed yet).
    fn stream_accept(&mut self, _handle: u64) -> Result<(u64, [u8; 4], u16), Errno> {
        Err(Errno::Again)
    }

    /// `NS_OP_STREAM_SEND`: the count the lane's buffer took (a
    /// stream's partial word).
    fn stream_send(&mut self, _handle: u64, _data: &[u8]) -> Result<usize, Errno> {
        Err(Errno::NoSys)
    }

    /// `NS_OP_STREAM_RECV`: the count out of the lane (`EAGAIN` when
    /// nothing landed; `0` at a FIN's drained end).
    fn stream_recv(&mut self, _handle: u64, _out: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::NoSys)
    }

    /// The resolver: start an A lookup, the query's handle.
    fn dns_start(&mut self, _name: &str) -> Result<u64, Errno> {
        Err(Errno::NoSys)
    }

    /// The lookup's answer (`EAGAIN` while pending, `ENOENT` no such name).
    fn dns_poll(&mut self, _handle: u64) -> Result<[u8; 4], Errno> {
        Err(Errno::NoSys)
    }

    /// `NS_OP_STREAM_STATE`: `(state, readable, writable)` — the
    /// connect/accept probes' own word.
    fn stream_state(&mut self, _handle: u64) -> Result<(u8, bool, bool), Errno> {
        Err(Errno::NoSys)
    }

    /// Whether srv-net rings the process's wake handle when a socket or
    /// a lookup changes ([`crate::wait`]); otherwise the waits poll.
    fn rings(&mut self) -> bool {
        false
    }
}

/// One IPv4 socket: what it knows of its connection. srv-net's own
/// socket, the *lane*, is opened by the first call that needs one:
/// srv-net has few of them.
///
/// Every call takes the network seam from its caller. The methods never
/// wait: a lane with nothing to do answers `EAGAIN`.
#[derive(Debug)]
pub struct Socket {
    /// The process's number for the socket (`st_ino`).
    id: u64,
    /// Where the search for a free ephemeral port starts.
    seed: u64,
    /// TCP; otherwise UDP.
    stream: bool,
    /// srv-net's handle.
    lane: Cell<Option<u64>>,
    peer: Cell<Option<([u8; 4], u16)>>,
    /// The local port; `0` — none yet.
    port: Cell<u16>,
    listening: Cell<bool>,
    /// A TCP dial whose outcome nobody has seen yet.
    connecting: Cell<bool>,
    /// `SO_ERROR`'s pending error; `0` — none.
    error: Cell<i32>,
    /// `shutdown(2)`'s halves. srv-net has no word for a half-close, so
    /// they act on this side only.
    shut_rd: Cell<bool>,
    shut_wr: Cell<bool>,
}

/// The first of the ephemeral ports.
const EPHEMERAL_BASE: u16 = 49152;

/// The state bits a child's fd row carries in its `kind` word (PM v13).
const CROSS_STREAM: u8 = 1;
const CROSS_LISTENING: u8 = 2;
const CROSS_CONNECTING: u8 = 4;
const CROSS_SHUT_RD: u8 = 8;
const CROSS_SHUT_WR: u8 = 16;
const CROSS_PEER: u8 = 32;

impl Socket {
    /// A socket with no lane. `salt` shifts the ephemeral ports, so a
    /// program started again does not dial from the port its last run
    /// used.
    pub fn new(id: u64, salt: u64, stream: bool) -> Self {
        Self {
            id,
            seed: id.wrapping_add(salt),
            stream,
            lane: Cell::new(None),
            peer: Cell::new(None),
            port: Cell::new(0),
            listening: Cell::new(false),
            connecting: Cell::new(false),
            error: Cell::new(0),
            shut_rd: Cell::new(false),
            shut_wr: Cell::new(false),
        }
    }

    /// The socket a spawned child gets (PM v13): the parent's lane, now
    /// held by both, and what the parent knew of it — the row's `kind`
    /// bits and `cursor` word ([`FileOps::inherit_kind`],
    /// [`FileOps::inherit_cursor`]). A pending `SO_ERROR` stays behind.
    pub fn adopted(id: u64, salt: u64, bits: u8, lane: u64, cursor: u64) -> Self {
        let s = Self::new(id, salt, bits & CROSS_STREAM != 0);
        s.lane.set((lane != 0).then_some(lane));
        s.port.set(cursor as u16);
        if bits & CROSS_PEER != 0 {
            let ip = ((cursor >> 32) as u32).to_be_bytes();
            s.peer.set(Some((ip, (cursor >> 16) as u16)));
        }
        s.listening.set(bits & CROSS_LISTENING != 0);
        s.connecting.set(bits & CROSS_CONNECTING != 0);
        s.shut_rd.set(bits & CROSS_SHUT_RD != 0);
        s.shut_wr.set(bits & CROSS_SHUT_WR != 0);
        s
    }

    /// Whether this is a TCP socket.
    pub fn is_stream(&self) -> bool {
        self.stream
    }

    /// srv-net's handle (`ENOTCONN` before there is a lane).
    pub fn lane(&self) -> Result<u64, Errno> {
        self.lane.get().ok_or(Errno::NoTConn)
    }

    /// `getpeername(2)`.
    pub fn peer(&self) -> Option<([u8; 4], u16)> {
        self.peer.get()
    }

    /// `getsockname(2)`'s port.
    pub fn port(&self) -> u16 {
        self.port.get()
    }

    /// `connect(2)`. UDP: the lane is aimed at once. TCP: the handshake
    /// begins; [`Socket::connected`] tells how it goes.
    pub fn connect(&self, to: [u8; 4], to_port: u16, net: &mut dyn NetPlane) -> Result<(), Errno> {
        if !self.stream {
            let old = self.lane.get();
            let (port, lane) = self.from_free_port(|port| net.dial(port, to, to_port))?;
            if let Some(old) = old {
                let _ = net.close(old);
            }
            self.aim(lane, port, (to, to_port));
            self.listening.set(false);
            return Ok(());
        }
        if let Some(lane) = self.lane.get() {
            // A second connect must not open a second lane.
            return Err(match net.stream_state(lane)?.0 {
                stream_state::CONNECTING => Errno::Already,
                stream_state::ESTABLISHED => Errno::IsConn,
                _ => Errno::ConnRefused,
            });
        }
        let dialed = match self.port.get() {
            0 => self.from_free_port(|port| net.stream_dial(port, to, to_port)),
            port => net.stream_dial(port, to, to_port).map(|lane| (port, lane)),
        };
        let (port, lane) = dialed.inspect_err(|e| self.error.set(e.code()))?;
        self.aim(lane, port, (to, to_port));
        self.connecting.set(true);
        Ok(())
    }

    fn aim(&self, lane: u64, port: u16, peer: ([u8; 4], u16)) {
        self.lane.set(Some(lane));
        self.port.set(port);
        self.peer.set(Some(peer));
    }

    /// How a TCP `connect` goes: `false` — still under way,
    /// `ECONNREFUSED` — it failed.
    pub fn connected(&self, net: &mut dyn NetPlane) -> Result<bool, Errno> {
        let (state, readable, writable) = net.stream_state(self.lane()?)?;
        if state == stream_state::CONNECTING {
            return Ok(false);
        }
        let failed = self.connecting.replace(false);
        // A peer that answered and hung up at once did connect.
        if state == stream_state::ESTABLISHED || readable || writable {
            return Ok(true);
        }
        if failed {
            self.error.set(Errno::ConnRefused.code());
        }
        Err(Errno::ConnRefused)
    }

    /// `SO_ERROR`: the pending error, taken. A dial nobody asked about
    /// since is asked about now: after a non-blocking `connect` this is
    /// how a program learns the outcome.
    pub fn take_error(&self, net: Option<&mut dyn NetPlane>) -> i32 {
        if let (true, Some(net)) = (self.connecting.get(), net) {
            let _ = self.connected(net);
        }
        self.error.replace(0)
    }

    /// `bind(2)`; port 0 takes an ephemeral one. UDP: srv-net opens the
    /// port at once. TCP: the port is only kept for `listen` and
    /// `connect`.
    pub fn bind(&self, port: u16, net: &mut dyn NetPlane) -> Result<(), Errno> {
        if self.stream {
            self.port.set(if port == 0 { self.ephemeral(0) } else { port });
            return Ok(());
        }
        let (port, lane) = match port {
            0 => self.from_free_port(|port| net.listen(port))?,
            port => (port, net.listen(port)?),
        };
        if let Some(old) = self.lane.replace(Some(lane)) {
            let _ = net.close(old);
        }
        self.port.set(port);
        self.listening.set(true);
        Ok(())
    }

    /// `listen(2)` on the port `bind` kept (`EINVAL` without one).
    pub fn listen(&self, net: &mut dyn NetPlane) -> Result<(), Errno> {
        if !self.stream {
            return Err(Errno::OpNotSup);
        }
        if self.listening.get() {
            return Ok(()); // a new backlog, which srv-net does not take
        }
        if self.port.get() == 0 || self.lane.get().is_some() {
            return Err(Errno::InVal);
        }
        self.lane.set(Some(net.stream_listen(self.port.get())?));
        self.listening.set(true);
        Ok(())
    }

    /// `accept(2)`: the connection as a socket of its own, numbered
    /// `id`. Its peer is [`Socket::peer`].
    pub fn accept(&self, id: u64, net: &mut dyn NetPlane) -> Result<Socket, Errno> {
        if !self.stream {
            return Err(Errno::OpNotSup);
        }
        let (lane, ip, port) = net.stream_accept(self.lane()?)?;
        let socket = Socket::new(id, 0, true);
        socket.aim(lane, self.port.get(), (ip, port));
        Ok(socket)
    }

    /// `send(2)`, or `sendto(2)` with `to`. A UDP socket without a lane
    /// opens one by its first `sendto`. TCP may take a part of `data`.
    pub fn send(
        &self,
        data: &[u8],
        to: Option<([u8; 4], u16)>,
        net: &mut dyn NetPlane,
    ) -> Result<usize, Errno> {
        if self.stream {
            if to.is_some() {
                return Err(Errno::OpNotSup);
            }
            let lane = self.lane()?;
            if self.shut_wr.get() {
                return Err(Errno::Pipe);
            }
            return match net.stream_send(lane, data)? {
                // The lane's buffer is full.
                0 if !data.is_empty() => Err(Errno::Again),
                n => Ok(n),
            };
        }
        if self.shut_wr.get() {
            return Err(Errno::Pipe);
        }
        let Some((ip, port)) = to else {
            let lane = self.lane()?;
            // A bound lane alone has nobody to send to.
            return if self.listening.get() { Err(Errno::NoTConn) } else { net.send(lane, data) };
        };
        let lane = match self.lane.get() {
            Some(lane) => lane,
            None => {
                let (from, lane) = self.from_free_port(|from| net.dial(from, ip, port))?;
                self.aim(lane, from, (ip, port));
                lane
            }
        };
        net.send_to(lane, ip, port, data)
    }

    /// `recv(2)`: the count, and a datagram's sender. `0` ends a TCP
    /// stream.
    pub fn recv(
        &self,
        out: &mut [u8],
        net: &mut dyn NetPlane,
    ) -> Result<(usize, Option<([u8; 4], u16)>), Errno> {
        let lane = self.lane()?;
        if self.shut_rd.get() || (self.stream && out.is_empty()) {
            return Ok((0, None));
        }
        if self.stream {
            return net.stream_recv(lane, out).map(|n| (n, None));
        }
        net.recv(lane, out).map(|(n, ip, port)| (n, Some((ip, port))))
    }

    /// `poll(2)`. A lane srv-net cannot tell about is an error, not a
    /// socket to wait for.
    pub fn ready(&self, net: &mut dyn NetPlane) -> Ready {
        const LOST: Ready = Ready { read: false, write: false, hup: false, err: true };
        let shut_rd = self.shut_rd.get();
        let Some(lane) = self.lane.get() else {
            return Ready { read: shut_rd, write: !self.stream, ..Ready::default() };
        };
        if !self.stream {
            return net.poll(lane).map_or(LOST, |waits| Ready {
                read: waits || shut_rd,
                write: true,
                ..Ready::default()
            });
        }
        net.stream_state(lane).map_or(LOST, |(state, readable, writable)| {
            // "Closed" is also a peer that only stopped sending: what
            // it sent still reads, and it still takes writes.
            let closed = state == stream_state::CLOSED;
            let gone = closed && !writable;
            Ready {
                read: readable || closed || shut_rd,
                write: writable && state != stream_state::CONNECTING,
                hup: gone,
                err: gone && !readable && self.connecting.get(),
            }
        })
    }

    /// `shutdown(2)`: `how` is 0 read, 1 write, 2 both.
    pub fn shutdown(&self, how: i32) -> Result<(), Errno> {
        if !(0..=2).contains(&how) {
            return Err(Errno::InVal);
        }
        if how != 1 {
            self.shut_rd.set(true);
        }
        if how != 0 {
            self.shut_wr.set(true);
        }
        Ok(())
    }

    /// The `step`-th ephemeral port to try.
    fn ephemeral(&self, step: u64) -> u16 {
        // A stride, so neighbours' runs of ports do not overlap.
        EPHEMERAL_BASE + (self.seed.wrapping_add(step * 1009) % 16000) as u16
    }

    /// Opens a lane from an ephemeral port, moving on while the port is
    /// somebody else's (the server keeps a port to one holder).
    fn from_free_port(
        &self,
        mut open: impl FnMut(u16) -> Result<u64, Errno>,
    ) -> Result<(u16, u64), Errno> {
        const TRIES: u64 = 8;
        for step in 0..TRIES {
            let port = self.ephemeral(step);
            match open(port) {
                Err(Errno::AddrInUse) => {}
                other => return other.map(|lane| (port, lane)),
            }
        }
        Err(Errno::AddrInUse)
    }
}

/// The network, or `EIO`: the process was not granted one.
fn net<'a>(cx: &'a mut Cx) -> Result<&'a mut dyn NetPlane, Errno> {
    cx.planes.net().ok_or(Errno::Io)
}

impl FileOps for Socket {
    fn read(&self, _file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        match self.recv(buf, net(cx)?) {
            Err(Errno::Again) => Err(cx.would_block()),
            r => r.map(|(n, _)| n),
        }
    }

    fn write(&self, _file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        self.send(data, None, net(cx)?)
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(Stat::from_synth(S_IFSOCK, self.id, 0, 0))
    }

    fn poll(&self, _file: &OpenFile, cx: &mut Cx) -> Ready {
        net(cx).map_or(Ready { err: true, ..Ready::default() }, |net| self.ready(net))
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        match self.lane.take() {
            Some(lane) => net(cx)?.close(lane),
            None => Ok(()),
        }
    }

    fn socket(&self) -> Option<&Socket> {
        Some(self)
    }

    fn inherit_word(&self) -> Option<u8> {
        Some(crate::task::PLANE_NET)
    }

    fn inherit_handle(&self) -> Option<u64> {
        Some(self.lane.get().unwrap_or(0))
    }

    fn inherit_kind(&self) -> Option<u8> {
        let bit = |on: bool, b: u8| if on { b } else { 0 };
        Some(
            bit(self.stream, CROSS_STREAM)
                | bit(self.listening.get(), CROSS_LISTENING)
                | bit(self.connecting.get(), CROSS_CONNECTING)
                | bit(self.shut_rd.get(), CROSS_SHUT_RD)
                | bit(self.shut_wr.get(), CROSS_SHUT_WR)
                | bit(self.peer.get().is_some(), CROSS_PEER),
        )
    }

    /// The local port, the peer's port `<< 16`, its address `<< 32`.
    fn inherit_cursor(&self) -> Option<u64> {
        let (ip, pport) = self.peer.get().unwrap_or(([0; 4], 0));
        Some(u64::from(self.port.get()) | u64::from(pport) << 16 | u64::from(u32::from_be_bytes(ip)) << 32)
    }

    fn rings(&self, cx: &mut Cx) -> bool {
        net(cx).is_ok_and(|net| net.rings())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// The fake net: a queue of datagrams the tests feed.
    struct FakeNet {
        pending: Vec<(Vec<u8>, [u8; 4], u16)>,
        dialed: usize,
    }

    impl NetPlane for FakeNet {
        fn dial(&mut self, _src: u16, _dst: [u8; 4], _dst_port: u16) -> Result<u64, Errno> {
            self.dialed += 1;
            Ok(self.dialed as u64)
        }
        fn listen(&mut self, _port: u16) -> Result<u64, Errno> {
            Err(Errno::InVal)
        }
        fn send(&mut self, _h: u64, data: &[u8]) -> Result<usize, Errno> {
            Ok(data.len())
        }
        fn send_to(&mut self, _h: u64, _dst: [u8; 4], _p: u16, data: &[u8]) -> Result<usize, Errno> {
            Ok(data.len())
        }
        fn recv(&mut self, _h: u64, out: &mut [u8]) -> Result<(usize, [u8; 4], u16), Errno> {
            match self.pending.pop() {
                Some((d, ip, p)) => {
                    let n = d.len().min(out.len());
                    out[..n].copy_from_slice(&d[..n]);
                    Ok((n, ip, p))
                }
                None => Err(Errno::Again),
            }
        }
        fn poll(&mut self, _h: u64) -> Result<bool, Errno> {
            Ok(!self.pending.is_empty())
        }
        fn close(&mut self, _h: u64) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// The sockaddr round trip: the wire order is big-endian.
    #[test]
    fn the_sockaddr_round_trip() {
        let a = SockaddrIn::new([10, 1, 2, 3], 1024);
        assert_eq!(a.port(), 1024);
        assert_eq!(a.octets(), [10, 1, 2, 3]);
        assert_eq!(core::mem::size_of::<SockaddrIn>(), 16);
        assert_eq!(a.sin_family, AF_INET as u16);
    }

    /// The lazy slot: recv before any lane refuses ENOTCONN's EINVAL
    /// word, sendto dials first, recv answers the datagram.
    #[test]
    fn the_lazy_slot_and_the_first_send_word() {
        let mut net = FakeNet { pending: Vec::new(), dialed: 0 };
        let s = Socket::new(1, 0, false);
        let mut buf = [0u8; 64];
        // No lane yet: the recv word refuses ENOTCONN.
        assert_eq!(s.recv(&mut buf, &mut net), Err(Errno::NoTConn));
        // The first sendto dials an ephemeral lane.
        assert_eq!(s.send(b"q", Some(([10, 0, 0, 1], 53)), &mut net).unwrap(), 1);
        assert_eq!(net.dialed, 1);
        assert_eq!(s.peer(), Some(([10, 0, 0, 1], 53)));
        // A datagram lands and comes home with its origin.
        net.pending.push((b"answer".to_vec(), [10, 0, 0, 1], 53));
        let (n, from) = s.recv(&mut buf, &mut net).unwrap();
        assert_eq!((n, from), (6, Some(([10, 0, 0, 1], 53))));
        assert_eq!(&buf[..6], b"answer");
        // The dry lane answers EAGAIN — and the poll word is honest
        // about it (the 2026-12-06 fix: the old assert expected
        // `true` from an empty pending queue — the fake's own word
        // is `!pending.is_empty()`, false here).
        assert_eq!(s.recv(&mut buf, &mut net), Err(Errno::Again));
        assert!(!s.ready(&mut net).read);
    }

    /// A port somebody else holds is not the end of the dial.
    #[test]
    fn a_taken_port_moves_the_dial_on() {
        struct Busy(Vec<u16>);
        impl NetPlane for Busy {
            fn dial(&mut self, src: u16, _: [u8; 4], _: u16) -> Result<u64, Errno> {
                self.0.push(src);
                if self.0.len() < 3 { Err(Errno::AddrInUse) } else { Ok(9) }
            }
            fn listen(&mut self, _: u16) -> Result<u64, Errno> {
                Err(Errno::AddrInUse)
            }
            fn send(&mut self, _: u64, _: &[u8]) -> Result<usize, Errno> {
                Err(Errno::Io)
            }
            fn send_to(&mut self, _: u64, _: [u8; 4], _: u16, _: &[u8]) -> Result<usize, Errno> {
                Err(Errno::Io)
            }
            fn recv(&mut self, _: u64, _: &mut [u8]) -> Result<(usize, [u8; 4], u16), Errno> {
                Err(Errno::Io)
            }
            fn poll(&mut self, _: u64) -> Result<bool, Errno> {
                Err(Errno::Io)
            }
            fn close(&mut self, _: u64) -> Result<(), Errno> {
                Ok(())
            }
        }
        let mut net = Busy(Vec::new());
        let s = Socket::new(1, u64::MAX - 5, false);
        s.connect([10, 0, 0, 1], 53, &mut net).unwrap();
        assert_eq!(net.0.len(), 3);
        assert!(net.0[0] != net.0[1] && net.0[1] != net.0[2]);
        assert_eq!(s.port(), net.0[2]);
        assert_eq!(s.bind(0, &mut net), Err(Errno::AddrInUse));
    }

    /// The bind word: port zero refuses EINVAL.
    #[test]
    fn the_bind_words() {
        let mut net = FakeNet { pending: Vec::new(), dialed: 0 };
        let s = Socket::new(1, 0, false);
        assert_eq!(s.bind(0, &mut net), Err(Errno::InVal));
    }
}
