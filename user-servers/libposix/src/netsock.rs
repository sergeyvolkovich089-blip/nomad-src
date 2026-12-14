//! The datagram-socket plane — `socket(2)`'s UDP row over srv-net's
//! netsockabi (the v2 listen wing included). The wire is one CALL per
//! word through the standard session model; the datagram payload
//! rides a conveyed frame (the GIO zero-copy discipline — all or
//! nothing, never fragmented).
//!
//! ## The POSIX mapping
//!
//! * `socket(AF_INET, SOCK_DGRAM, 0)` — a **local** slot (no server
//!   round trip: the server's socket table is bounded at 16, a lazy
//!   slot never spends one). `AF_INET` is the only family; `SOCK_STREAM`
//!   rides srv-net's v3 wing (TCP over smoltcp — the dial/listen/
//!   accept/send/recv row below); anything else answers
//!   `EAFNOSUPPORT`/`ENOSYS`.
//! * `connect(2)` → `NS_OP_DIAL` (binds an ephemeral source port,
//!   aims the lane); `bind(2)` → `NS_OP_LISTEN` (the server's own
//!   door); `sendto`/`recvfrom` aim and answer per call; `send`/
//!   `recv` ride the dialed lane.
//! * `recv` on an empty lane answers **`EAGAIN`** (srv-net's POLL is
//!   the readiness probe; the blocking word is the C row's park-slice
//!   loop — the B round's discipline).
//! * `sendto` on a never-dialed socket dials an ephemeral lane first
//!   (the "connect on first send" UDP word), then rides it.
//!
//! ## The sockaddr shape
//!
//! musl's `struct sockaddr_in` — `sin_family` u16, `sin_port` u16
//! **big-endian**, `sin_addr` u32 big-endian, `sin_zero[8]`. The
//! [`SockaddrIn`] row is that shape, `repr(C)`, 16 bytes.
//!
//! ## What is honestly absent
//!
//! No `AF_UNIX` (a `socketpair` is the pipe ring), no TCP, no
//! `getpeername` on a listen lane, no socket options beyond the
//! accepted-and-inert `SO_*` vocabulary. The errno row maps
//! srv-net's statuses: `E_REFUSED` → `ECONNREFUSED` (the table
//! full), `E_EMPTY` → `EAGAIN`, `E_TOO_LARGE` → `EMSGSIZE`,
//! `E_TOO_SMALL` → `EMSGSIZE`, the transport damage → `EIO`.

use crate::errno::Errno;
use alloc::collections::BTreeMap;

/// `AF_INET` (musl: 2).
pub const AF_INET: i32 = 2;
/// `AF_UNSPEC` (musl: 0).
pub const AF_UNSPEC: i32 = 0;
/// `AF_UNIX` (musl: 1) — present in the vocabulary, refused in the
/// plane (the pipe ring is the pair word).
pub const AF_UNIX: i32 = 1;
/// `SOCK_DGRAM` (musl: 2).
pub const SOCK_DGRAM: i32 = 2;
/// `SOCK_STREAM` (musl: 1) — the vocabulary word, refused until the
/// TCP round.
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

/// The fd description's **stream kind word** (the v3 wing's marker:
/// a `Plane::Sock` descriptor whose kind is this rides the stream
/// words — the fs kinds' row owns the fs plane, this one the lane).
pub const FS_KIND_STREAM: u8 = 0x51;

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
}

/// One socket's local half: the server handle once the lane exists,
/// the peer word once aimed (the C surface's own state).
struct Sock {
    server_id: Option<u64>,
    /// The dialed peer (connect's own word; None on a listen lane).
    peer: Option<([u8; 4], u16)>,
    /// The bound source port (an ephemeral word once a dial happened).
    bound: u16,
    /// The listen word (bind()'s own door).
    listening: bool,
    /// The pending socket error (`SO_ERROR`'s row, B.2): a refused
    /// dial or a dead connect probe lands here; the getsockopt read
    /// takes and clears it. 0 = none.
    so_error: i32,
    /// The local half-close bits (shutdown's row — the wire has no
    /// FIN word yet, so the refusal is the client's own: a SHUT_RD
    /// lane reads EOF, a SHUT_WR lane sends EPIPE).
    shut_rd: bool,
    shut_wr: bool,
}

/// The socket table: the local slots `socket(2)` allocates (lazily —
/// no server word spent until a lane is needed).
#[derive(Default)]
pub struct SockTable {
    socks: BTreeMap<u64, Sock>,
    next: u64,
    /// Shifts the ephemeral ports, so a program started again does not
    /// dial from the port its last run used.
    pub salt: u64,
}

/// The ephemeral port word's base (srv-net owns its own; the local
/// row's honest floor: 49152+).
const EPHEMERAL_BASE: u16 = 49152;

impl SockTable {
    /// The born table.
    pub fn new() -> Self {
        SockTable { socks: BTreeMap::new(), next: 1, salt: 0 }
    }

    /// `socket(2)`: the local slot id (the vocabulary gate is the
    /// caller's — this table holds AF_INET slots; the fd description's
    /// kind word carries datagram vs stream).
    pub fn alloc(&mut self) -> u64 {
        let id = self.next;
        self.next += 1;
        self.socks.insert(
            id,
            Sock {
                server_id: None,
                peer: None,
                bound: 0,
                listening: false,
                so_error: 0,
                shut_rd: false,
                shut_wr: false,
            },
        );
        id
    }

    fn row(&self, id: u64) -> Result<&Sock, Errno> {
        self.socks.get(&id).ok_or(Errno::BadF)
    }

    /// The row's server handle (the battery's own probe word — the
    /// lane's id at the server's table; `ENOTCONN` when no lane).
    pub fn row_handle(&self, id: u64) -> Result<u64, Errno> {
        self.row(id)?.server_id.ok_or(Errno::NoTConn)
    }

    /// `connect(2)`: the dial word — the aimed lane's server handle
    /// lands in the slot, the peer word rides home.
    pub fn connect(
        &mut self,
        id: u64,
        dst: [u8; 4],
        dst_port: u16,
        net: &mut dyn NetPlane,
    ) -> Result<(), Errno> {
        let old = self.row(id)?.server_id;
        let (src_port, handle) = self.from_free_port(id, |port| net.dial(port, dst, dst_port))?;
        if let Some(prev) = old {
            let _ = net.close(prev);
        }
        let row = self.socks.get_mut(&id).ok_or(Errno::BadF)?;
        row.server_id = Some(handle);
        row.peer = Some((dst, dst_port));
        row.bound = src_port;
        Ok(())
    }

    /// `bind(2)`: the listen word — the server's own door. Port 0
    /// takes an ephemeral word (B.2 — POSIX's own assign rule).
    pub fn bind(&mut self, id: u64, port: u16, net: &mut dyn NetPlane) -> Result<(), Errno> {
        let old = self.row(id)?.server_id;
        let (port, handle) = match port {
            0 => self.from_free_port(id, |port| net.listen(port))?,
            port => (port, net.listen(port)?),
        };
        if let Some(prev) = old {
            let _ = net.close(prev);
        }
        let row = self.socks.get_mut(&id).ok_or(Errno::BadF)?;
        row.server_id = Some(handle);
        row.bound = port;
        row.listening = true;
        Ok(())
    }

    /// `send(2)`: the dialed lane's word (a listen lane refuses —
    /// `ENOTCONN`, musl's own: an aimed word on an unaimed slot).
    pub fn send(&mut self, id: u64, data: &[u8], net: &mut dyn NetPlane) -> Result<usize, Errno> {
        let row = self.row(id)?;
        let Some(handle) = row.server_id else {
            return Err(Errno::NoTConn);
        };
        if row.listening {
            // A listen lane has no aim: send() refuses, send_to() is
            // the word (musl's ENOTCONN = 89).
            return Err(Errno::NoTConn);
        }
        if row.shut_wr {
            return Err(Errno::Pipe);
        }
        net.send(handle, data)
    }

    /// `sendto(2)`: the aimed word on either lane — a fresh socket
    /// dials an ephemeral lane first (the UDP "connect on first
    /// send" word), a listen lane answers `SEND_TO`, a dialed lane
    /// re-aims through `SEND_TO`.
    pub fn send_to(
        &mut self,
        id: u64,
        dst: [u8; 4],
        dst_port: u16,
        data: &[u8],
        net: &mut dyn NetPlane,
    ) -> Result<usize, Errno> {
        let row = self.row(id)?;
        if row.shut_wr {
            return Err(Errno::Pipe);
        }
        let handle = match row.server_id {
            Some(h) => h,
            None => {
                // The fresh slot: dial the ephemeral lane first.
                let (src_port, h) = self.from_free_port(id, |port| net.dial(port, dst, dst_port))?;
                let row = self.socks.get_mut(&id).ok_or(Errno::BadF)?;
                row.server_id = Some(h);
                row.bound = src_port;
                row.peer = Some((dst, dst_port));
                h
            }
        };
        net.send_to(handle, dst, dst_port, data)
    }

    /// `recv(2)`/`recvfrom(2)`: the datagram and its origin (the
    /// `EAGAIN` word when the lane is dry — the plane's own).
    pub fn recv(
        &mut self,
        id: u64,
        out: &mut [u8],
        net: &mut dyn NetPlane,
    ) -> Result<(usize, [u8; 4], u16), Errno> {
        let row = self.row(id)?;
        let Some(handle) = row.server_id else {
            return Err(Errno::NoTConn); // ENOTCONN (89)
        };
        if row.shut_rd {
            return Ok((0, [0; 4], 0)); // the local EOF word
        }
        net.recv(handle, out)
    }

    /// `poll(2)`'s word: readable when a datagram waits.
    pub fn poll(&self, id: u64, net: &mut dyn NetPlane) -> Result<bool, Errno> {
        let row = self.row(id)?;
        match row.server_id {
            Some(h) => net.poll(h),
            None => Ok(false),
        }
    }

    /// `close(2)`: the lane's own close.
    pub fn close(&mut self, id: u64, net: &mut dyn NetPlane) -> Result<(), Errno> {
        if let Some(mut row) = self.socks.remove(&id) {
            if let Some(h) = row.server_id.take() {
                return net.close(h);
            }
        }
        Ok(())
    }

    // -- the stream wing (v3 — TCP) -----------------------------------

    /// `connect(2)` on a stream slot: the dial word (the handshake is
    /// asynchronous — `stream_connected` answers its progress).
    pub fn stream_connect(
        &mut self,
        id: u64,
        dst: [u8; 4],
        dst_port: u16,
        net: &mut dyn NetPlane,
    ) -> Result<(), Errno> {
        // Already dialed: a second connect must not open a second lane.
        if let Some(handle) = self.row(id)?.server_id {
            return Err(match net.stream_state(handle)?.0 {
                stream_state::CONNECTING => Errno::Already,
                stream_state::ESTABLISHED => Errno::IsConn,
                _ => Errno::ConnRefused,
            });
        }
        let dialed = self.from_free_port(id, |port| net.stream_dial(port, dst, dst_port));
        let (src_port, handle) = match dialed {
            Ok(lane) => lane,
            Err(e) => {
                // The refused dial lands in SO_ERROR's row too (the
                // nonblocking connect's report word).
                if let Some(row) = self.socks.get_mut(&id) {
                    row.so_error = e.code();
                }
                return Err(e);
            }
        };
        let row = self.socks.get_mut(&id).ok_or(Errno::BadF)?;
        row.server_id = Some(handle);
        row.peer = Some((dst, dst_port));
        row.bound = src_port;
        Ok(())
    }

    /// The stream connect's probe: `Ok(true)` = established (the
    /// success word), `Ok(false)` = still connecting,
    /// `ECONNREFUSED` = the lane died. A lane-less slot refuses
    /// `ENOTCONN` (the probe before a connect).
    pub fn stream_connected(&mut self, id: u64, net: &mut dyn NetPlane) -> Result<bool, Errno> {
        let row = self.row(id)?;
        let Some(handle) = row.server_id else {
            return Err(Errno::NoTConn);
        };
        let (state, _r, _w) = net.stream_state(handle)?;
        match state {
            s if s == stream_state::ESTABLISHED => Ok(true),
            s if s == stream_state::CLOSED => {
                // The dead probe lands in SO_ERROR's row (B.2).
                if let Some(row) = self.socks.get_mut(&id) {
                    row.so_error = Errno::ConnRefused.code();
                }
                Err(Errno::ConnRefused)
            }
            _ => Ok(false),
        }
    }

    /// `bind(2)` on a stream slot: the LOCAL word — the port lands in
    /// the row (the door's own word; the server round trip is the
    /// listen's, never the bind's — POSIX's own flow). Port 0 takes an
    /// ephemeral word (B.2), readable through getsockname.
    pub fn bind_port(&mut self, id: u64, port: u16) -> Result<(), Errno> {
        let port = if port == 0 { self.ephemeral(id) } else { port };
        let row = self.socks.get_mut(&id).ok_or(Errno::BadF)?;
        row.bound = port;
        Ok(())
    }

    /// The ephemeral port word: the salted slot hash in the dynamic
    /// range (the same word the dials use).
    fn ephemeral(&self, id: u64) -> u16 {
        EPHEMERAL_BASE + (id.wrapping_add(self.salt) % 16000) as u16
    }

    /// Opens a lane from an ephemeral port, moving on while the port is
    /// somebody else's (the server keeps a port to one holder).
    fn from_free_port(
        &self,
        id: u64,
        mut open: impl FnMut(u16) -> Result<u64, Errno>,
    ) -> Result<(u16, u64), Errno> {
        const TRIES: u64 = 8;
        for step in 0..TRIES {
            // A stride, so neighbours' runs of ports do not overlap.
            let port = self.ephemeral(id.wrapping_add(step * 1009));
            match open(port) {
                Err(Errno::AddrInUse) => {}
                other => return other.map(|handle| (port, handle)),
            }
        }
        Err(Errno::AddrInUse)
    }

    /// `shutdown(2)` (B.2): the LOCAL half-close — the wire has no FIN
    /// word yet, so the bits live in the row: a SHUT_RD lane reads EOF,
    /// a SHUT_WR lane sends `EPIPE`. `how`: 0 read, 1 write, 2 both.
    pub fn shutdown(&mut self, id: u64, how: i32) -> Result<(), Errno> {
        let row = self.socks.get_mut(&id).ok_or(Errno::BadF)?;
        match how {
            0 => row.shut_rd = true,
            1 => row.shut_wr = true,
            2 => {
                row.shut_rd = true;
                row.shut_wr = true;
            }
            _ => return Err(Errno::InVal),
        }
        Ok(())
    }

    /// `getsockopt(SO_ERROR)` (B.2): take and clear the pending error.
    pub fn take_error(&mut self, id: u64) -> Result<i32, Errno> {
        let row = self.socks.get_mut(&id).ok_or(Errno::BadF)?;
        let e = row.so_error;
        row.so_error = 0;
        Ok(e)
    }

    /// `listen(2)` on a stream slot: the TCP door's word — the port
    /// the bind stored (the door's own word; `EINVAL` when no bind
    /// rode first).
    pub fn stream_listen(&mut self, id: u64, net: &mut dyn NetPlane) -> Result<(), Errno> {
        let row = self.row(id)?;
        if row.bound == 0 {
            return Err(Errno::InVal); // never bound — the door has no word
        }
        let port = row.bound;
        let handle = net.stream_listen(port)?;
        let row = self.socks.get_mut(&id).ok_or(Errno::BadF)?;
        row.server_id = Some(handle);
        row.listening = true;
        Ok(())
    }

    /// `accept(2)` on a listening stream slot: the accepted lane's
    /// OWN slot (a fresh local id, the server handle the accept
    /// answered, the peer word home) — `EAGAIN` when nothing landed.
    pub fn stream_accept(
        &mut self,
        id: u64,
        net: &mut dyn NetPlane,
    ) -> Result<(u64, [u8; 4], u16), Errno> {
        // The door's own words, read before the mutable work.
        let (bound, handle) = {
            let row = self.row(id)?;
            (row.bound, row.server_id)
        };
        let Some(handle) = handle else {
            return Err(Errno::NoTConn);
        };
        let (lane, ip, port) = net.stream_accept(handle)?;
        let slot = self.alloc();
        let new_row = self.socks.get_mut(&slot).ok_or(Errno::BadF)?;
        new_row.server_id = Some(lane);
        new_row.peer = Some((ip, port));
        new_row.bound = bound;
        Ok((slot, ip, port))
    }

    /// `send(2)` on a stream lane: the count the buffer took (the
    /// partial word — a stream, not a datagram).
    pub fn stream_send(
        &mut self,
        id: u64,
        data: &[u8],
        net: &mut dyn NetPlane,
    ) -> Result<usize, Errno> {
        let row = self.row(id)?;
        let Some(handle) = row.server_id else {
            return Err(Errno::NoTConn);
        };
        if row.shut_wr {
            return Err(Errno::Pipe);
        }
        net.stream_send(handle, data)
    }

    /// `recv(2)` on a stream lane: the count (a `0` is a drained FIN,
    /// `EAGAIN` the nothing-yet word).
    pub fn stream_recv(
        &mut self,
        id: u64,
        out: &mut [u8],
        net: &mut dyn NetPlane,
    ) -> Result<usize, Errno> {
        let row = self.row(id)?;
        let Some(handle) = row.server_id else {
            return Err(Errno::NoTConn);
        };
        if row.shut_rd {
            return Ok(0); // the local EOF word
        }
        net.stream_recv(handle, out)
    }

    /// `poll(2)` readiness for a TCP stream lane: `(readable, writable, hup)`.
    pub fn stream_poll(
        &self,
        id: u64,
        net: &mut dyn NetPlane,
    ) -> Result<(bool, bool, bool), Errno> {
        let row = self.row(id)?;
        let Some(handle) = row.server_id else {
            return Ok((false, false, false));
        };
        let (state, readable, writable) = net.stream_state(handle)?;
        let hup = state == stream_state::CLOSED;
        let rin = readable || hup;
        let rout = state == stream_state::ESTABLISHED && writable;
        Ok((rin, rout, hup))
    }

    /// The peer word (`getpeername`'s own row — the C surface reads
    /// it back).
    pub fn peer(&self, id: u64) -> Result<Option<([u8; 4], u16)>, Errno> {
        Ok(self.row(id)?.peer)
    }

    /// The bound port word (`getsockname`'s own row).
    pub fn bound(&self, id: u64) -> Result<u16, Errno> {
        Ok(self.row(id)?.bound)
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
        let mut t = SockTable::new();
        let mut net = FakeNet { pending: Vec::new(), dialed: 0 };
        let s = t.alloc();
        let mut buf = [0u8; 64];
        // No lane yet: the recv word refuses ENOTCONN.
        assert_eq!(t.recv(s, &mut buf, &mut net), Err(Errno::NoTConn));
        // The first sendto dials an ephemeral lane.
        assert_eq!(t.send_to(s, [10, 0, 0, 1], 53, b"q", &mut net).unwrap(), 1);
        assert_eq!(net.dialed, 1);
        assert_eq!(t.peer(s).unwrap(), Some(([10, 0, 0, 1], 53)));
        // A datagram lands and comes home with its origin.
        net.pending.push((b"answer".to_vec(), [10, 0, 0, 1], 53));
        let (n, ip, port) = t.recv(s, &mut buf, &mut net).unwrap();
        assert_eq!((n, ip, port), (6, [10, 0, 0, 1], 53));
        assert_eq!(&buf[..6], b"answer");
        // The dry lane answers EAGAIN — and the poll word is honest
        // about it (the 2026-12-06 fix: the old assert expected
        // `true` from an empty pending queue — the fake's own word
        // is `!pending.is_empty()`, false here).
        assert_eq!(t.recv(s, &mut buf, &mut net), Err(Errno::Again));
        assert!(!t.poll(s, &mut net).unwrap());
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
        let mut t = SockTable::new();
        t.salt = u64::MAX - 5;
        let mut net = Busy(Vec::new());
        let s = t.alloc();
        t.connect(s, [10, 0, 0, 1], 53, &mut net).unwrap();
        assert_eq!(net.0.len(), 3);
        assert!(net.0[0] != net.0[1] && net.0[1] != net.0[2]);
        assert_eq!(t.bound(s).unwrap(), net.0[2]);
        assert_eq!(t.bind(s, 0, &mut net), Err(Errno::AddrInUse));
    }

    /// The bind word: port zero refuses EINVAL.
    #[test]
    fn the_bind_words() {
        let mut t = SockTable::new();
        let mut net = FakeNet { pending: Vec::new(), dialed: 0 };
        let s = t.alloc();
        assert_eq!(t.bind(s, 0, &mut net), Err(Errno::InVal));
    }
}
