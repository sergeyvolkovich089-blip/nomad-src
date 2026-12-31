//! The datagram socket plane — the frozen NSOCK protocol over the
//! session model (AUTH-REMOTE-DESIGN.md §1). The v1 drop ("net: CALL
//! dropped (sockets unfrozen)") is gone: a client CALL arrives as a
//! REQ-shaped doorbell word through `ServerLoop::poll_once` and the
//! plane answers it the same poll turn.
//!
//! The plane owns a table of smoltcp UDP sockets (handle → socket),
//! each dialed by one caller badge and aimed at one destination —
//! the AUTHR (8899) and KDC (88) shapes: short request/reply
//! exchanges, no park on this plane in v1 (the caller parks in its
//! own session wait). The datagram payload rides a conveyed frame
//! (the GIO zero-copy discipline: the frame cap rides the train, the
//! copy is all-or-nothing; a datagram is under one page, a frame
//! range is page-multiples — the geometry is safe by construction).
//!
//! **Runs only on the target** for the real frame IO; the plane's
//! logic is pure over `SocketSet` and host-tested against the real
//! smoltcp stack on a loopback device (the strongest seam the
//! discipline allows: the protocol itself, not a fake of it).

use alloc::vec::Vec;
use smoltcp::iface::SocketSet;
use smoltcp::socket::dns;
use smoltcp::socket::tcp;
use smoltcp::socket::udp;
use smoltcp::socket::Socket;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{IpAddress, IpEndpoint};

use netsockabi::*;

/// One client's socket bound (2026-12-08: the table itself grows; the
/// old global 16 let any one client — or 16 apps — exhaust it for all).
/// A client past this refuses; others are untouched.
pub const SOCKETS_PER_CLIENT: usize = 64;
/// Per-socket receive metadata slots.
pub const DGRAM_META: usize = 4;
/// Per-socket receive payload bytes (four full datagrams).
pub const DGRAM_BUF: usize = 4 * MAX_DGRAM as usize;
/// Per-TCP-lane buffer bytes each way (the echo socket's own shape — 8
/// KiB, the smoke's own budget).
pub const STREAM_BUF: usize = 8192;
/// How long a dial waits for the peer before its lane turns CLOSED.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a door waits for the last word of a handshake: a SYN whose
/// sender went silent must not hold the door.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a closed lane may take to deliver its data and its FIN.
pub const LINGER: Duration = Duration::from_secs(30);
/// One client's closed lanes still finishing; past it the oldest is
/// reset.
pub const LINGERING_PER_CLIENT: usize = SOCKETS_PER_CLIENT;

// ---------------------------------------------------------------------------
// The plane
// ---------------------------------------------------------------------------

/// The lane's kind — the v3 word: the datagram plane and the stream
/// plane share the table, never a verb (the mix refuses
/// [`E_NOT_STREAM`] — the wall each side of the plane).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A UDP lane — dialed (aimed) or listen (the v2 server wing).
    Dgram,
    /// A TCP door — [`NS_OP_STREAM_LISTEN`]'s word (ACCEPT re-arms it).
    Listen,
    /// A TCP lane — dialed or accepted.
    Stream,
}

/// One dialed socket: the owner badge (a handle is only ever
/// answered to the badge that dialed it — a caller cannot reach into
/// another's lane), the lane's kind, the aimed destination (`None`
/// on a listen lane — the v2 server wing: RECV answers whoever sent,
/// SEND_TO aims the reply at the origin; the door's port on a TCP
/// listener), and the set's handle.
struct Entry {
    /// The wire handle (the id the caller holds — never reused within
    /// the server's life; the row index is NOT the id, a CLOSE frees
    /// the row for a later socket under a fresh id).
    id: u64,
    /// Who holds it (v6): the dialer, and the apps the manager gave it
    /// to. It closes when the last one lets go.
    holders: Vec<u64>,
    kind: Kind,
    dst: Option<IpEndpoint>,
    /// The local port: smoltcp hands a packet to the first socket that
    /// matches, so the plane itself keeps a port to one holder.
    port: u16,
    handle: smoltcp::iface::SocketHandle,
}

/// A TCP socket whose client closed it (or died): it stays in the set
/// until its data and its FIN (or RST) are out.
struct Lingering {
    owner: u64,
    handle: smoltcp::iface::SocketHandle,
    /// Set by the first [`SocketPlane::tick`] that sees it.
    deadline: Option<Instant>,
}

/// Whether a door's socket holds a connection ACCEPT can hand out: the
/// handshake is over and the peer did not reset it.
fn landed(socket: &tcp::Socket) -> bool {
    matches!(socket.state(), tcp::State::Established | tcp::State::CloseWait)
}

/// Drops the datagrams at the head of an aimed lane's queue that did not
/// come from its destination (`connect(2)`'s filter). A listen lane, and
/// a lane aimed at a group, hear everyone.
fn drop_strangers(socket: &mut udp::Socket, dst: Option<IpEndpoint>) {
    let Some(dst) = dst else { return };
    if dst.addr.is_multicast() || dst.addr.is_broadcast() {
        return;
    }
    while matches!(socket.peek(), Ok((_, meta)) if meta.endpoint != dst) {
        let _ = socket.recv();
    }
}

/// One turn of the echo service: sends back what fits (the rest waits in
/// the receive buffer), answers the peer's FIN, and listens again once
/// the connection is over.
pub fn echo_turn(socket: &mut tcp::Socket, port: u16) {
    let mut buffer = [0u8; 1024];
    loop {
        let room = (socket.send_capacity() - socket.send_queue()).min(buffer.len());
        if room == 0 || !socket.can_recv() || !socket.can_send() {
            break;
        }
        let Ok(len) = socket.recv_slice(&mut buffer[..room]) else { break };
        let _ = socket.send_slice(&buffer[..len]);
    }
    match socket.state() {
        tcp::State::CloseWait if !socket.can_recv() => socket.close(),
        tcp::State::Closed => {
            let _ = socket.listen(port);
        }
        _ => {}
    }
}

/// A client's wake lane (SET_WAKE) and what its sockets looked like
/// when it was last told.
struct Wake {
    owner: u64,
    cap: u64,
    seen: u64,
}

/// FNV-1a: a short word for "has anything of this client's changed".
struct Fnv(u64);
impl core::hash::Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
    }
}

/// The socket table: dial, send, recv, close, poll — pure over the
/// shared `SocketSet` (the main loop polls the same set's interface;
/// sends ride the next poll's wire, receives land at the poll's
/// ingress — the stack's own disciplines).
pub struct SocketPlane {
    entries: Vec<Option<Entry>>,
    next: u64,
    /// The resolver socket (v4) — `None` until the stack arms one (no
    /// DNS server known: DNS_START refuses).
    dns: Option<smoltcp::iface::SocketHandle>,
    /// The live lookups: `(owner, id, smoltcp's query)` — the ids share
    /// the lanes' never-reused counter.
    queries: Vec<Option<(u64, u64, dns::QueryHandle)>>,
    /// The closed TCP lanes still talking to their peers.
    lingering: Vec<Lingering>,
    /// The clients' wake lanes.
    wakes: Vec<Wake>,
    /// `KEEP` marks: `(owner, handle)` to survive the owner's execve.
    keeps: Vec<(u64, u64)>,
    /// Bumped by every pass of the stack that moved packets: a client
    /// with a lookup in flight is told about each (smoltcp has no way
    /// to look at an answer without taking it).
    dns_epoch: u64,
    /// A TCP port the stack itself listens on (the echo service).
    pub reserved_tcp: Option<u16>,
    /// What the interface was asked to be and what it has now: the
    /// answer to IFACE_INFO and CONFIG_GET. The main loop fills it in.
    pub net: NetState,
    /// A configuration a client has just set, for the main loop to apply.
    pub wanted: Option<NetConfig>,
}

/// Per-client cap on concurrent lookups (the resolver's own slots are
/// shared by every client).
pub const DNS_PER_CLIENT: usize = 4;
/// The resolver's query slots (smoltcp's storage).
pub const DNS_SLOTS: usize = 8;

/// A fresh resolver socket aimed at `servers` (the stack arms it once
/// and re-aims it on every lease).
pub fn dns_socket(servers: &[IpAddress]) -> dns::Socket<'static> {
    let slots: Vec<Option<dns::DnsQuery>> = (0..DNS_SLOTS).map(|_| None).collect();
    dns::Socket::new(servers, slots)
}

impl SocketPlane {
    /// An empty plane (the sockets land in the caller's set as they
    /// dial).
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            next: 1,
            dns: None,
            queries: Vec::new(),
            lingering: Vec::new(),
            wakes: Vec::new(),
            keeps: Vec::new(),
            dns_epoch: 0,
            reserved_tcp: None,
            net: NetState::default(),
            wanted: None,
        }
    }

    /// Whether a lane already holds the UDP port.
    fn udp_port_taken(&self, port: u16) -> bool {
        self.entries.iter().flatten().any(|e| e.kind == Kind::Dgram && e.port == port)
    }

    /// Whether a door (a client's or the stack's) holds the TCP port.
    fn tcp_door_taken(&self, port: u16) -> bool {
        self.reserved_tcp == Some(port)
            || self.entries.iter().flatten().any(|e| e.kind == Kind::Listen && e.port == port)
    }

    /// Takes a TCP socket from its client: the peer gets the queued data
    /// and a FIN (`abort`: a RST), and [`Self::tick`] removes the socket
    /// once they are out.
    fn retire(
        &mut self,
        set: &mut SocketSet,
        owner: u64,
        handle: smoltcp::iface::SocketHandle,
        abort: bool,
    ) {
        let socket = set.get_mut::<tcp::Socket>(handle);
        if abort {
            socket.abort();
        } else {
            socket.close();
        }
        if socket.state() == tcp::State::Closed && socket.remote_endpoint().is_none() {
            set.remove(handle);
            return;
        }
        let held = self.lingering.iter().filter(|l| l.owner == owner).count();
        if held >= LINGERING_PER_CLIENT {
            let oldest = self.lingering.iter().find(|l| {
                l.owner == owner && set.get::<tcp::Socket>(l.handle).state() != tcp::State::Closed
            });
            if let Some(oldest) = oldest {
                set.get_mut::<tcp::Socket>(oldest.handle).abort();
            }
        }
        self.lingering.push(Lingering { owner, handle, deadline: None });
    }

    /// The plane's housekeeping, after every poll of the interface: the
    /// closed lanes that are done leave the set, the doors whose
    /// connection died before ACCEPT listen again, and an established
    /// lane loses its handshake timeout (an idle one lives on).
    pub fn tick(&mut self, set: &mut SocketSet, now: Instant) {
        self.lingering.retain_mut(|l| {
            let deadline = *l.deadline.get_or_insert(now + LINGER);
            let socket = set.get_mut::<tcp::Socket>(l.handle);
            // A RST still to be sent keeps the endpoint.
            let done = socket.state() == tcp::State::Closed && socket.remote_endpoint().is_none();
            if !done && now < deadline {
                return true;
            }
            if !done && socket.state() != tcp::State::Closed {
                // Out of time: a RST, and one more period to send it.
                socket.abort();
                l.deadline = Some(now + LINGER);
                return true;
            }
            set.remove(l.handle);
            false
        });
        for entry in self.entries.iter().flatten() {
            if entry.kind == Kind::Dgram {
                continue;
            }
            let socket = set.get_mut::<tcp::Socket>(entry.handle);
            match socket.state() {
                tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived => {}
                tcp::State::Closed | tcp::State::TimeWait if entry.kind == Kind::Listen => {
                    socket.abort();
                    let _ = socket.listen(entry.port);
                    socket.set_timeout(Some(HANDSHAKE_TIMEOUT));
                }
                _ => socket.set_timeout(None),
            }
        }
    }

    /// `SET_WAKE`: `owner`'s lane is `cap`; the lane it replaces, for
    /// the caller to release.
    pub fn set_wake(&mut self, set: &mut SocketSet, owner: u64, cap: u64) -> Option<u64> {
        let seen = self.signature(set, owner);
        match self.wakes.iter_mut().find(|w| w.owner == owner) {
            Some(w) => {
                w.seen = seen;
                Some(core::mem::replace(&mut w.cap, cap))
            }
            None => {
                self.wakes.push(Wake { owner, cap, seen });
                None
            }
        }
    }

    /// The lane of a client that is gone, for the caller to release.
    pub fn take_wake(&mut self, owner: u64) -> Option<u64> {
        let i = self.wakes.iter().position(|w| w.owner == owner)?;
        Some(self.wakes.swap_remove(i).cap)
    }

    /// A word that changes when anything a client may wait for changes.
    fn signature(&self, set: &SocketSet, owner: u64) -> u64 {
        use core::hash::{Hash, Hasher};
        let mut h = Fnv(0xcbf2_9ce4_8422_2325);
        for e in self.entries.iter().flatten().filter(|e| e.holders.contains(&owner)) {
            e.id.hash(&mut h);
            match e.kind {
                Kind::Dgram => {
                    let s = set.get::<udp::Socket>(e.handle);
                    (s.can_recv(), s.can_send()).hash(&mut h);
                }
                Kind::Listen => landed(set.get::<tcp::Socket>(e.handle)).hash(&mut h),
                Kind::Stream => {
                    let s = set.get::<tcp::Socket>(e.handle);
                    core::mem::discriminant(&s.state()).hash(&mut h);
                    (s.can_recv(), s.can_send(), s.may_recv()).hash(&mut h);
                }
            }
        }
        if self.queries.iter().flatten().any(|q| q.0 == owner) {
            self.dns_epoch.hash(&mut h);
        }
        h.finish()
    }

    /// Before a pass of the stack: what the clients' own requests
    /// changed is not news to them.
    pub fn settle(&mut self, set: &SocketSet) {
        for i in 0..self.wakes.len() {
            self.wakes[i].seen = self.signature(set, self.wakes[i].owner);
        }
    }

    /// After a pass of the stack: a word to every client whose sockets
    /// changed. `moved` — the pass moved packets.
    pub fn ring<I: FrameIo>(&mut self, set: &SocketSet, io: &mut I, moved: bool) {
        if moved {
            self.dns_epoch = self.dns_epoch.wrapping_add(1);
        }
        let mut i = 0;
        while i < self.wakes.len() {
            let now = self.signature(set, self.wakes[i].owner);
            if now != self.wakes[i].seen {
                self.wakes[i].seen = now;
                if !io.wake(self.wakes[i].cap) {
                    io.release(self.wakes.swap_remove(i).cap);
                    continue;
                }
            }
            i += 1;
        }
    }

    /// Arms the resolver socket (the stack's own — added to its set).
    pub fn set_dns(&mut self, handle: Option<smoltcp::iface::SocketHandle>) {
        self.dns = handle;
    }

    /// The armed resolver socket.
    pub fn dns_handle(&self) -> Option<smoltcp::iface::SocketHandle> {
        self.dns
    }

    /// `DNS_START` (v4) — an A lookup of the frame's `len`-byte name.
    pub fn dns_start<I: FrameIo>(
        &mut self,
        cx: &mut smoltcp::iface::Context,
        set: &mut SocketSet,
        io: &mut I,
        owner: u64,
        len: u64,
        frame_cap: u64,
    ) -> Result<u64, u64> {
        if len == 0 || len > MAX_DNS_NAME {
            return Err(E_BAD_ARGS);
        }
        let Some(h) = self.dns else {
            return Err(E_REFUSED);
        };
        let held = self.queries.iter().flatten().filter(|q| q.0 == owner).count();
        if held >= DNS_PER_CLIENT {
            return Err(E_REFUSED);
        }
        let mut buf = [0u8; MAX_DNS_NAME as usize];
        io.read_frame(frame_cap, len as usize, &mut buf[..len as usize])?;
        let name = core::str::from_utf8(&buf[..len as usize]).map_err(|_| E_BAD_ARGS)?;
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_') {
            return Err(E_BAD_ARGS);
        }
        let socket = set.get_mut::<dns::Socket>(h);
        let q = socket
            .start_query(cx, name, smoltcp::wire::DnsQueryType::A)
            .map_err(|e| match e {
                dns::StartQueryError::NoFreeSlot => E_REFUSED,
                _ => E_BAD_ARGS,
            })?;
        let id = self.next;
        self.next = self.next.saturating_add(1);
        match self.queries.iter().position(|q| q.is_none()) {
            Some(i) => self.queries[i] = Some((owner, id, q)),
            None => self.queries.push(Some((owner, id, q))),
        }
        Ok(id)
    }

    /// `DNS_POLL` (v4) — `(count, first_ip)` once the lookup lands.
    pub fn dns_poll(&mut self, set: &mut SocketSet, owner: u64, handle: u64) -> Result<(u64, u64), u64> {
        let idx = self
            .queries
            .iter()
            .position(|q| matches!(q, Some((o, id, _)) if *o == owner && *id == handle))
            .ok_or(E_BAD_HANDLE)?;
        let Some(h) = self.dns else {
            self.queries[idx] = None;
            return Err(E_NOT_FOUND);
        };
        let (_, _, q) = self.queries[idx].expect("found above");
        let socket = set.get_mut::<dns::Socket>(h);
        match socket.get_query_result(q) {
            Err(dns::GetQueryResultError::Pending) => Err(E_EMPTY),
            Err(dns::GetQueryResultError::Failed) => {
                self.queries[idx] = None;
                Err(E_NOT_FOUND)
            }
            Ok(addrs) => {
                self.queries[idx] = None;
                let first = addrs.iter().find_map(|a| match a {
                    IpAddress::Ipv4(v4) => {
                        let o = v4.octets();
                        Some(ip_pack(o[0], o[1], o[2], o[3]))
                    }
                    #[allow(unreachable_patterns)]
                    _ => None,
                });
                match first {
                    Some(ip) => Ok((addrs.len() as u64, ip)),
                    None => Err(E_NOT_FOUND),
                }
            }
        }
    }

    /// Cancels `owner`'s lookup `handle` (CLOSE's resolver half).
    fn dns_cancel(&mut self, set: &mut SocketSet, owner: u64, handle: u64) -> bool {
        let Some(idx) = self
            .queries
            .iter()
            .position(|q| matches!(q, Some((o, id, _)) if *o == owner && *id == handle))
        else {
            return false;
        };
        let (_, _, q) = self.queries[idx].take().expect("found above");
        if let Some(h) = self.dns {
            set.get_mut::<dns::Socket>(h).cancel_query(q);
        }
        true
    }

    /// Re-arms the resolver (a new lease): every live lookup is
    /// cancelled — their handles answer E_BAD_HANDLE.
    pub fn dns_reset(&mut self, set: &mut SocketSet, servers: &[IpAddress]) {
        if let Some(h) = self.dns {
            let socket = set.get_mut::<dns::Socket>(h);
            for (_, _, q) in self.queries.drain(..).flatten() {
                socket.cancel_query(q);
            }
            socket.update_servers(servers);
        }
    }

    /// `IFACE_INFO` (v4) — `(r0, r1)` per the wire.
    pub fn iface_info(&self) -> (u64, u64) {
        let n = &self.net;
        let live = if n.flags & NET_STATE_CONFIGURED != 0 { IFACE_CONFIGURED } else { 0 };
        let dhcp = if n.config.manual { 0 } else { IFACE_DHCP };
        (iface_word(n.address as u64, n.prefix as u64, live | dhcp), n.gateway as u64 | (n.dns[0] as u64) << 32)
    }

    /// A free row for one more of `owner`'s sockets (the table grows);
    /// `None` — `owner` already holds [`SOCKETS_PER_CLIENT`].
    fn free_slot(&mut self, owner: u64) -> Option<usize> {
        if self.held(owner) >= SOCKETS_PER_CLIENT {
            return None;
        }
        Some(match self.entries.iter().position(|e| e.is_none()) {
            Some(i) => i,
            None => {
                self.entries.push(None);
                self.entries.len() - 1
            }
        })
    }

    fn find(&self, owner: u64, handle: u64) -> Option<usize> {
        // The owner check is the lane's own wall: another caller's
        // handle is as good as no handle (E_BAD_HANDLE, not a leak).
        if handle == NO_HANDLE {
            return None;
        }
        self.entries
            .iter()
            .position(|e| matches!(e, Some(en) if en.id == handle && en.holders.contains(&owner)))
    }

    /// The datagram verbs' wall: a TCP lane (or door) under a UDP verb
    /// refuses [`E_NOT_STREAM`] — never a typed-socket panic inside the
    /// set (`get_mut::<udp::Socket>` on a TCP handle aborts the server).
    fn expect_dgram(&self, idx: usize) -> Result<(), u64> {
        match self.entries.get(idx) {
            Some(Some(e)) if e.kind == Kind::Dgram => Ok(()),
            _ => Err(E_NOT_STREAM),
        }
    }

    /// `DIAL` — bind `src_port`, aim at `dst`, answer a handle.
    /// Refuses a zero port (the wire's own rule), an out-of-range
    /// port, and a full table (the honest [`E_REFUSED`] — the caller
    /// may CLOSE and retry).
    pub fn dial(
        &mut self,
        set: &mut SocketSet,
        owner: u64,
        dst_ip: u64,
        dst_port: u64,
        src_port: u64,
    ) -> Result<u64, u64> {
        if dst_port == 0 || src_port == 0 || dst_port > 0xFFFF || src_port > 0xFFFF {
            return Err(E_BAD_ARGS);
        }
        let (o0, o1, o2, o3) = ip_unpack(dst_ip);
        let dst = IpEndpoint::new(IpAddress::v4(o0, o1, o2, o3), dst_port as u16);
        let Some(slot) = self.free_slot(owner) else {
            return Err(E_REFUSED);
        };
        if self.udp_port_taken(src_port as u16) {
            return Err(E_IN_USE);
        }
        let meta: Vec<udp::PacketMetadata> = (0..DGRAM_META)
            .map(|_| udp::PacketMetadata::EMPTY)
            .collect();
        let rx = udp::PacketBuffer::new(meta, alloc::vec![0u8; DGRAM_BUF]);
        let meta: Vec<udp::PacketMetadata> = (0..DGRAM_META)
            .map(|_| udp::PacketMetadata::EMPTY)
            .collect();
        let tx = udp::PacketBuffer::new(meta, alloc::vec![0u8; DGRAM_BUF]);
        let mut socket = udp::Socket::new(rx, tx);
        // The bind is the whole listen promise: the source port is
        // the caller's own lane (a refused bind refuses the dial).
        socket.bind(src_port as u16).map_err(|_| E_REFUSED)?;

        let handle = set.add(socket);
        let id = self.next;
        self.next = self.next.saturating_add(1);

        self.entries[slot] = Some(Entry {
            id,
            holders: alloc::vec![owner],
            kind: Kind::Dgram,
            dst: Some(dst),
            port: src_port as u16,
            handle,
        });
        Ok(id)
    }

    /// `LISTEN` (v2) — bind `port` with no aimed destination: a
    /// server's own door. RECV answers whoever sent; SEND_TO aims
    /// the reply at the origin a RECV reply carried. The same
    /// refusals as the dial (the wire's own rules).
    pub fn listen(&mut self, set: &mut SocketSet, owner: u64, port: u64) -> Result<u64, u64> {
        if port == 0 || port > 0xFFFF {
            return Err(E_BAD_ARGS);
        }
        let Some(slot) = self.free_slot(owner) else {
            return Err(E_REFUSED);
        };
        if self.udp_port_taken(port as u16) {
            return Err(E_IN_USE);
        }
        let meta: Vec<udp::PacketMetadata> = (0..DGRAM_META)
            .map(|_| udp::PacketMetadata::EMPTY)
            .collect();
        let rx = udp::PacketBuffer::new(meta, alloc::vec![0u8; DGRAM_BUF]);
        let meta: Vec<udp::PacketMetadata> = (0..DGRAM_META)
            .map(|_| udp::PacketMetadata::EMPTY)
            .collect();
        let tx = udp::PacketBuffer::new(meta, alloc::vec![0u8; DGRAM_BUF]);
        let mut socket = udp::Socket::new(rx, tx);
        // The bind is the whole listen promise: the port is the
        // server's own door.
        socket.bind(port as u16).map_err(|_| E_REFUSED)?;
        let handle = set.add(socket);
        let id = self.next;
        self.next = self.next.saturating_add(1);
        self.entries[slot] = Some(Entry {
            id,
            holders: alloc::vec![owner],
            kind: Kind::Dgram,
            dst: None,
            port: port as u16,
            handle,
        });
        Ok(id)
    }

    /// `SEND` — copy `len` bytes of the conveyed frame out through
    /// the handle's socket. The copy is all-or-nothing at the frame
    /// seam's own error discipline.
    pub fn send<I: FrameIo>(
        &mut self,
        set: &mut SocketSet,
        io: &mut I,
        owner: u64,
        handle: u64,
        len: u64,
        frame_cap: u64,
    ) -> Result<(), u64> {
        if len == 0 || len > MAX_DGRAM {
            return Err(if len > MAX_DGRAM {
                E_TOO_LARGE
            } else {
                E_BAD_ARGS
            });
        }
        let idx = self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
        self.expect_dgram(idx)?;
        let mut buf = [0u8; MAX_DGRAM as usize];
        io.read_frame(frame_cap, len as usize, &mut buf[..len as usize])?;
        let entry = self.entries[idx].as_ref().expect("checked by find");
        // SEND demands an aimed (dialed) lane — the mix with a listen
        // lane refuses (the v2 wing's own wall).
        let Some(dst) = entry.dst else {
            return Err(E_BAD_ARGS);
        };
        let socket = set.get_mut::<udp::Socket>(entry.handle);
        // The aimed destination rides the dial — the AUTHR/KDC
        // shapes never re-aim mid-session.
        socket
            .send_slice(&buf[..len as usize], dst)
            .map_err(|e| match e {
                udp::SendError::Unaddressable => E_BAD_ARGS,
                udp::SendError::BufferFull => E_REFUSED,
            })
    }

    /// `SEND_TO` (v2) — copy `len` bytes of the conveyed frame out
    /// through a **listen** handle, aimed at `src` — the origin word
    /// a RECV reply carried (the server's reply lane: the answer
    /// goes to whoever asked, not to a dialed destination).
    pub fn send_to<I: FrameIo>(
        &mut self,
        set: &mut SocketSet,
        io: &mut I,
        owner: u64,
        handle: u64,
        len: u64,
        src: u64,
        frame_cap: u64,
    ) -> Result<(), u64> {
        if len == 0 || len > MAX_DGRAM {
            return Err(if len > MAX_DGRAM {
                E_TOO_LARGE
            } else {
                E_BAD_ARGS
            });
        }
        let idx = self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
        self.expect_dgram(idx)?;
        // The origin word: ip (low 32) | port (high 16).
        let port = recv_src_port(src);
        let ip = src & 0xFFFF_FFFF;
        if port == 0 || port > 0xFFFF {
            return Err(E_BAD_ARGS);
        }
        let (o0, o1, o2, o3) = ip_unpack(ip);
        let dst = IpEndpoint::new(IpAddress::v4(o0, o1, o2, o3), port as u16);
        let mut buf = [0u8; MAX_DGRAM as usize];
        io.read_frame(frame_cap, len as usize, &mut buf[..len as usize])?;

        let entry = self.entries[idx].as_ref().expect("checked by find");
        // SEND_TO demands a listen lane — the mix with an aimed lane
        // refuses (the v2 wing's own wall).
        if entry.dst.is_some() {
            return Err(E_BAD_ARGS);
        }

        let socket = set.get_mut::<udp::Socket>(entry.handle);

        socket
            .send_slice(&buf[..len as usize], dst)
            .map_err(|e| match e {
                udp::SendError::Unaddressable => E_BAD_ARGS,
                udp::SendError::BufferFull => E_REFUSED,
            })
    }

    /// `RECV` — take the next datagram into the conveyed frame;
    /// answers `(len, src_ip, src_port)` so a reply can be aimed
    /// back at the origin.
    pub fn recv<I: FrameIo>(
        &mut self,
        set: &mut SocketSet,
        io: &mut I,
        owner: u64,
        handle: u64,
        buf_len: u64,
        frame_cap: u64,
    ) -> Result<(u64, u64, u64), u64> {
        // The caller's capacity, up to the one page the seam maps: a
        // buffer larger than a datagram is an ordinary one.
        if buf_len == 0 || buf_len > MAX_STREAM {
            return Err(E_BAD_ARGS);
        }
        let idx = self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
        self.expect_dgram(idx)?;
        let entry = self.entries[idx].as_ref().expect("checked by find");
        let socket = set.get_mut::<udp::Socket>(entry.handle);
        drop_strangers(socket, entry.dst);
        let mut buf = [0u8; MAX_DGRAM as usize];
        // The plane's own buffer covers the ceiling; the caller's
        // frame covers the all-or-nothing rule.
        // Peek first, dequeue only after the frame took the bytes: a
        // refused frame (too small, an unmappable cap) leaves the
        // datagram queued for the next RECV — never a silent loss.
        let (n, meta) = match socket.peek_slice(&mut buf) {
            Ok((n, meta)) => (n, *meta),
            Err(udp::RecvError::Exhausted) => return Err(E_EMPTY),
            Err(udp::RecvError::Truncated) => {
                // Past the plane's ceiling: no frame could ever take it
                // — dropped (left queued, the peek would wedge the lane
                // on it forever).
                let _ = socket.recv();
                return Err(E_TOO_LARGE);
            }
        };
        if n as u64 > buf_len {
            return Err(E_TOO_SMALL);
        }
        io.write_frame(frame_cap, buf_len as usize, &buf[..n])?;
        // The peeked datagram, consumed (the same one: single-threaded
        // set, nothing ran in between).
        let _ = socket.recv();
        let src_ip = match meta.endpoint.addr {
            IpAddress::Ipv4(a) => {
                let o = a.octets();
                ip_pack(o[0], o[1], o[2], o[3])
            }
            // Unreachable while smoltcp is built IPv4-only; kept for an
            // IPv6-enabled build.
            #[allow(unreachable_patterns)]
            _ => return Err(E_BAD_ARGS),
        };
        Ok((n as u64, src_ip, meta.endpoint.port as u64))
    }

    /// `CLOSE` — release the handle. A TCP lane's socket outlives it
    /// until the peer has the queued data and the FIN; a connection
    /// nobody accepted is reset with its door.
    pub fn close(&mut self, set: &mut SocketSet, owner: u64, handle: u64) -> Result<(), u64> {
        if self.dns_cancel(set, owner, handle) {
            return Ok(());
        }
        let idx = self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
        self.let_go(set, idx, owner);
        Ok(())
    }

    /// `owner` stops holding row `idx`; the last holder's going closes it.
    fn let_go(&mut self, set: &mut SocketSet, idx: usize, owner: u64) {
        let Some(entry) = self.entries[idx].as_mut() else { return };
        entry.holders.retain(|&h| h != owner);
        if entry.holders.is_empty() {
            let entry = self.entries[idx].take().expect("present");
            self.release_entry(set, entry, owner);
        }
    }

    fn release_entry(&mut self, set: &mut SocketSet, entry: Entry, closer: u64) {
        match entry.kind {
            Kind::Dgram => {
                set.remove(entry.handle);
            }
            Kind::Listen | Kind::Stream => {
                self.retire(set, closer, entry.handle, entry.kind == Kind::Listen)
            }
        }
    }

    /// How many sockets `owner` holds.
    fn held(&self, owner: u64) -> usize {
        self.entries.iter().flatten().filter(|e| e.holders.contains(&owner)).count()
    }

    /// `owner`'s lookups end (they never pass to another holder).
    pub fn drop_lookups(&mut self, set: &mut SocketSet, owner: u64) {
        let lookups: Vec<u64> =
            self.queries.iter().flatten().filter(|q| q.0 == owner).map(|q| q.1).collect();
        for id in lookups {
            self.dns_cancel(set, owner, id);
        }
    }

    /// `owner` is gone: its lookups end, it lets go of every socket, and
    /// a socket nobody else holds closes.
    pub fn drop_owner(&mut self, set: &mut SocketSet, owner: u64) {
        self.drop_lookups(set, owner);
        self.keeps.retain(|k| k.0 != owner);
        for idx in 0..self.entries.len() {
            if self.entries[idx].as_ref().is_some_and(|e| e.holders.contains(&owner)) {
                self.let_go(set, idx, owner);
            }
        }
    }

    /// `GIVE` (v6): `dst` holds `src`'s socket `handle` too.
    pub fn give(&mut self, src: u64, handle: u64, dst: u64) -> Result<(), u64> {
        let idx = self.find(src, handle).ok_or(E_BAD_HANDLE)?;
        if self.entries[idx].as_ref().is_some_and(|e| e.holders.contains(&dst)) {
            return Ok(());
        }
        if self.held(dst) >= SOCKETS_PER_CLIENT {
            return Err(E_REFUSED);
        }
        self.entries[idx].as_mut().expect("found").holders.push(dst);
        Ok(())
    }

    /// `CLONE` (v6): `dst` holds every socket `src` holds — or none.
    pub fn clone_holder(&mut self, src: u64, dst: u64) -> Result<(), u64> {
        let new = self
            .entries
            .iter()
            .flatten()
            .filter(|e| e.holders.contains(&src) && !e.holders.contains(&dst))
            .count();
        if self.held(dst) + new > SOCKETS_PER_CLIENT {
            return Err(E_REFUSED);
        }
        for e in self.entries.iter_mut().flatten() {
            if e.holders.contains(&src) && !e.holders.contains(&dst) {
                e.holders.push(dst);
            }
        }
        Ok(())
    }

    /// `KEEP` (v6): `handle` ≠ 0 marks one of `owner`'s sockets to
    /// survive its `execve`; 0 commits — `owner` lets go of the rest.
    pub fn keep(&mut self, set: &mut SocketSet, owner: u64, handle: u64) -> Result<(), u64> {
        if handle != NO_HANDLE {
            self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
            if !self.keeps.contains(&(owner, handle)) {
                self.keeps.push((owner, handle));
            }
            return Ok(());
        }
        self.drop_lookups(set, owner);
        for idx in 0..self.entries.len() {
            let Some(e) = self.entries[idx].as_ref() else { continue };
            if e.holders.contains(&owner) && !self.keeps.contains(&(owner, e.id)) {
                self.let_go(set, idx, owner);
            }
        }
        self.keeps.retain(|k| k.0 != owner);
        Ok(())
    }

    /// `POLL` — is a datagram waiting on the handle?
    pub fn poll(&mut self, set: &mut SocketSet, owner: u64, handle: u64) -> Result<bool, u64> {
        let idx = self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
        self.expect_dgram(idx)?;
        let entry = self.entries[idx].as_ref().expect("checked by find");
        let socket = set.get_mut::<udp::Socket>(entry.handle);
        drop_strangers(socket, entry.dst);
        Ok(socket.can_recv())
    }

    // -- the stream wing (v3 — TCP) ------------------------------------

    /// One fresh TCP socket with the plane's own buffer budget each
    /// way (the echo socket's shape).
    fn stream_socket() -> tcp::Socket<'static> {
        let rx = tcp::SocketBuffer::new(alloc::vec![0u8; STREAM_BUF]);
        let tx = tcp::SocketBuffer::new(alloc::vec![0u8; STREAM_BUF]);
        tcp::Socket::new(rx, tx)
    }

    /// `STREAM_DIAL` — open a TCP lane: bind `src_port`, aim at
    /// `dst_ip:dst_port`, answer a handle. The connect is
    /// **asynchronous** (the stack's own polls drive the handshake —
    /// `stream_state` answers its progress; a refused handshake turns
    /// the state CLOSED).
    pub fn stream_dial(
        &mut self,
        cx: &mut smoltcp::iface::Context,
        set: &mut SocketSet,
        owner: u64,
        dst_ip: u64,
        dst_port: u64,
        src_port: u64,
    ) -> Result<u64, u64> {
        if dst_port == 0 || src_port == 0 || dst_port > 0xFFFF || src_port > 0xFFFF {
            return Err(E_BAD_ARGS);
        }
        let (o0, o1, o2, o3) = ip_unpack(dst_ip);
        let dst = IpEndpoint::new(IpAddress::v4(o0, o1, o2, o3), dst_port as u16);

        let Some(slot) = self.free_slot(owner) else {
            return Err(E_REFUSED);
        };

        // The same connection twice (a closed lane may still be finishing
        // it): the peer's packets would reach only the first.
        let twin = set.iter().any(|(_, s)| {
            matches!(s, Socket::Tcp(t) if t.remote_endpoint() == Some(dst)
                && t.local_endpoint().is_some_and(|l| l.port == src_port as u16))
        });
        if twin {
            return Err(E_IN_USE);
        }

        let mut socket = Self::stream_socket();
        socket.set_timeout(Some(DIAL_TIMEOUT));
        // The local endpoint: the caller's own port (the lane's word);
        // the address is the stack's (the interface's own choice —
        // the port-only shape leaves the address unspecified and the
        // connect picks the interface's source address).
        if socket.connect(cx, dst, src_port as u16).is_err() {
            return Err(E_REFUSED);
        }
        let handle = set.add(socket);
        let id = self.next;
        self.next = self.next.saturating_add(1);
        self.entries[slot] = Some(Entry {
            id,
            holders: alloc::vec![owner],
            kind: Kind::Stream,
            dst: Some(dst),
            port: src_port as u16,
            handle,
        });
        Ok(id)
    }

    /// `STREAM_LISTEN` — bind `port` as a TCP door: the smoltcp
    /// discipline is one-connection-per-listener, so ACCEPT re-arms a
    /// fresh listener under the same port (the door never closes).
    pub fn stream_listen(
        &mut self,
        set: &mut SocketSet,
        owner: u64,
        port: u64,
    ) -> Result<u64, u64> {
        if port == 0 || port > 0xFFFF {
            return Err(E_BAD_ARGS);
        }
        let Some(slot) = self.free_slot(owner) else {
            return Err(E_REFUSED);
        };
        if self.tcp_door_taken(port as u16) {
            return Err(E_IN_USE);
        }
        let mut socket = Self::stream_socket();
        socket.set_timeout(Some(HANDSHAKE_TIMEOUT));
        socket.listen(port as u16).map_err(|_| E_REFUSED)?;
        let handle = set.add(socket);
        let id = self.next;
        self.next = self.next.saturating_add(1);
        self.entries[slot] = Some(Entry {
            id,
            holders: alloc::vec![owner],
            kind: Kind::Listen,
            dst: None,
            port: port as u16,
            handle,
        });
        Ok(id)
    }

    /// `STREAM_ACCEPT` — take the next landed connection off a listen
    /// handle: the listener socket that BECAME the connection turns
    /// into the accepted stream under a fresh id, and a fresh listener
    /// re-arms under the same port in its place (the door stays open —
    /// the id the caller holds keeps serving). Answers the accepted
    /// handle and the peer's packed address; nothing landed yet →
    /// [`E_EMPTY`].
    pub fn stream_accept(
        &mut self,
        set: &mut SocketSet,
        owner: u64,
        handle: u64,
    ) -> Result<(u64, u64), u64> {
        let idx = self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
        let entry = self.entries[idx].as_ref().expect("checked by find");
        if entry.kind != Kind::Listen {
            return Err(E_NOT_STREAM);
        }
        let socket = set.get_mut::<tcp::Socket>(entry.handle);
        if !landed(socket) {
            return Err(E_EMPTY); // no connection landed yet
        }
        // The peer's word (the accepted lane's own endpoint).
        let peer = socket.remote_endpoint();
        let port = entry.port;
        let accepted = entry.handle;
        let door_holders = entry.holders.clone();
        // The accepted stream: the connected socket moves to a fresh
        // slot under a fresh id (POSIX's accepted fd).
        let Some(free) = self.free_slot(owner) else {
            return Err(E_REFUSED);
        };
        set.get_mut::<tcp::Socket>(accepted).set_timeout(None);
        let acc_id = self.next;
        self.next = self.next.saturating_add(1);
        self.entries[free] = Some(Entry {
            id: acc_id,
            holders: alloc::vec![owner],
            kind: Kind::Stream,
            dst: peer,
            port,
            handle: accepted,
        });
        // The fresh listener under the same port — the door stays
        // open at the caller's own id.
        let mut listener = Self::stream_socket();
        listener.set_timeout(Some(HANDSHAKE_TIMEOUT));
        listener.listen(port).map_err(|_| E_REFUSED)?;
        let lhandle = set.add(listener);
        self.entries[idx] = Some(Entry {
            id: handle,
            holders: door_holders,
            kind: Kind::Listen,
            dst: None,
            port,
            handle: lhandle,
        });
        // The peer's packed address (the RECV reply's own shape).
        let packed = match peer.map(|p| p.addr) {
            Some(IpAddress::Ipv4(a)) => {
                let o = a.octets();
                ip_pack(o[0], o[1], o[2], o[3]) | ((peer.map(|p| p.port as u64).unwrap_or(0)) << 32)
            }
            _ => 0,
        };
        Ok((acc_id, packed))
    }

    /// `STREAM_SEND` — copy `len` bytes of the conveyed frame into the
    /// lane's send buffer: the answer is the count TAKEN (a stream, not
    /// a datagram — partial sends are the word; `0` = the buffer is
    /// full, the caller's own retry).
    pub fn stream_send<I: FrameIo>(
        &mut self,
        set: &mut SocketSet,
        io: &mut I,
        owner: u64,
        handle: u64,
        len: u64,
        frame_cap: u64,
    ) -> Result<u64, u64> {
        if len == 0 || len > MAX_STREAM {
            return Err(if len > MAX_STREAM {
                E_TOO_LARGE
            } else {
                E_BAD_ARGS
            });
        }
        let idx = self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
        let entry = self.entries[idx].as_ref().expect("checked by find");
        if entry.kind != Kind::Stream {
            return Err(E_NOT_STREAM);
        }
        let mut buf = [0u8; MAX_STREAM as usize];
        io.read_frame(frame_cap, len as usize, &mut buf[..len as usize])?;
        let socket = set.get_mut::<tcp::Socket>(entry.handle);
        if !socket.is_open() {
            return Err(E_CLOSED); // a refused dial or a closed lane
        }
        let took = socket.send_slice(&buf[..len as usize]).unwrap_or(0) as u64;
        Ok(took)
    }

    /// `STREAM_RECV` — take up to `buf_len` bytes out of the lane into
    /// the conveyed frame: the answer is the count; nothing landed
    /// answers [`E_EMPTY`]; a drained-closed lane answers the plain `0`
    /// (EOF's own word — a FIN'd lane, read out to the end).
    pub fn stream_recv<I: FrameIo>(
        &mut self,
        set: &mut SocketSet,
        io: &mut I,
        owner: u64,
        handle: u64,
        buf_len: u64,
        frame_cap: u64,
    ) -> Result<u64, u64> {
        if buf_len == 0 || buf_len > MAX_STREAM {
            return Err(E_BAD_ARGS);
        }
        let idx = self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
        let entry = self.entries[idx].as_ref().expect("checked by find");
        if entry.kind != Kind::Stream {
            return Err(E_NOT_STREAM);
        }
        let socket = set.get_mut::<tcp::Socket>(entry.handle);
        if !socket.can_recv() {
            return match socket.state() {
                // EOF: the peer's FIN landed (or the lane is dead) and
                // the buffer is read out. CLOSE_WAIT counts: smoltcp
                // calls it open, but nothing more can arrive.
                tcp::State::CloseWait
                | tcp::State::LastAck
                | tcp::State::Closing
                | tcp::State::TimeWait
                | tcp::State::Closed => Ok(0),
                _ => Err(E_EMPTY), // live lane, nothing landed yet
            };
        }
        let mut buf = [0u8; MAX_STREAM as usize];
        // Peek first, dequeue only after the frame took the bytes: a
        // refused frame must not punch a hole in the stream.
        let n = socket.peek_slice(&mut buf[..buf_len as usize]).unwrap_or(0);
        io.write_frame(frame_cap, buf_len as usize, &buf[..n])?;
        let n = socket.recv_slice(&mut buf[..n]).unwrap_or(0);
        Ok(n as u64)
    }

    /// `STREAM_STATE` — the lane's own word: the state (connecting /
    /// established / closed) and the readiness bits (readable,
    /// writable — the poll probe's stream sibling).
    pub fn stream_state(
        &mut self,
        set: &mut SocketSet,
        owner: u64,
        handle: u64,
    ) -> Result<(u64, u64), u64> {
        let idx = self.find(owner, handle).ok_or(E_BAD_HANDLE)?;
        let entry = self.entries[idx].as_ref().expect("checked by find");
        if entry.kind == Kind::Listen {
            // The door's own word (the poll probe on a listening
            // socket): CONNECTING while it waits, ESTABLISHED +
            // READABLE once a connection landed — ACCEPT would answer.
            let socket = set.get_mut::<tcp::Socket>(entry.handle);
            return Ok(if landed(socket) {
                (STREAM_ESTABLISHED, STREAM_READABLE)
            } else {
                (STREAM_CONNECTING, 0)
            });
        }
        if entry.kind != Kind::Stream {
            return Err(E_NOT_STREAM);
        }
        let socket = set.get_mut::<tcp::Socket>(entry.handle);
        let state = match socket.state() {
            tcp::State::SynSent | tcp::State::SynReceived => STREAM_CONNECTING,
            tcp::State::Established => STREAM_ESTABLISHED,
            _ => STREAM_CLOSED,
        };
        let ready = u64::from(socket.can_recv()) * STREAM_READABLE
            | u64::from(socket.can_send()) * STREAM_WRITABLE;
        Ok((state, ready))
    }
}

// ---------------------------------------------------------------------------
// The frame-IO seam
// ---------------------------------------------------------------------------

/// The datagram payload seam: a conveyed frame cap → bytes out, bytes
/// into a conveyed frame. The real half maps the range at a scratch
/// page and copies; the fake half is the host tests' book.
pub trait FrameIo {
    /// Reads `len` bytes of the frame `cap` into `out` (out is
    /// exactly `len` long — the copy is the plane's own).
    fn read_frame(&mut self, cap: u64, len: usize, out: &mut [u8]) -> Result<(), u64>;
    /// Writes `bytes` into the frame `cap` (sized `buf_len` by the
    /// protocol's geometry word).
    fn write_frame(&mut self, cap: u64, buf_len: usize, bytes: &[u8]) -> Result<(), u64>;
    /// Releases the frame cap the request conveyed (the client's
    /// one-shot REF moved into this server's table — once the copy is
    /// done it is nobody's). The default keeps it (host fakes).
    fn release(&mut self, _cap: u64) {}
    /// Sends a word down a wake lane without waiting; `false` — the
    /// lane is closed.
    fn wake(&mut self, _cap: u64) -> bool {
        true
    }
    /// Keeps the interface's configuration for the next start; `false` —
    /// there is nowhere to.
    fn keep_config(&mut self, _bytes: &[u8]) -> bool {
        false
    }
}

/// The real frame IO (the nomad target): one scratch page. Only the
/// first page of the client's frame is mapped, whatever its size (a
/// larger one would leave its tail mapped behind the unmap and block
/// every later copy), and the mapping is pinned: the client may destroy
/// its frame in the middle of the copy. A refused map is the client's
/// bad argument.
///
/// **Runs only on the target.**
pub struct RealFrameIo {
    /// The server's own AS cap (`ROLE_SELF_AS` — the map authority).
    pub as_cap: u64,
    /// Where the interface's configuration is kept (`None`: no file server).
    pub store: Option<crate::store::ConfigStore>,
}

/// The stack's frame-copy page. Kept above the NIC driver's BAR mapping
/// window at `0x6000_...`, and below its slab window at `0x6900_...`.
pub const SCRATCH: u64 = 0x0000_6400_0000_0000;

impl FrameIo for RealFrameIo {
    fn read_frame(&mut self, cap: u64, len: usize, out: &mut [u8]) -> Result<(), u64> {
        use nomad::cap::{CapHandle, CapKind, Rights};
        let map = nomad::mem::mem_map_range_pinned(
            CapHandle(cap as usize),
            CapKind::Ref,
            CapHandle(self.as_cap as usize),
            CapKind::Ref,
            SCRATCH as usize,
            Rights::READ,
            0,
            1,
        );
        if let nomad::SysResult::Err(_) = map {
            return Err(E_BAD_ARGS);
        }
        // SAFETY: the frame's first page is mapped at SCRATCH and len
        // is at most one page.
        unsafe {
            let src = core::slice::from_raw_parts(SCRATCH as *const u8, len);
            out.copy_from_slice(src);
        }
        let _ = nomad::mem::mem_unmap_kind(
            CapHandle(self.as_cap as usize),
            CapKind::Ref,
            SCRATCH as usize,
            4096,
        );
        Ok(())
    }

    fn write_frame(&mut self, cap: u64, buf_len: usize, bytes: &[u8]) -> Result<(), u64> {
        use nomad::cap::{CapHandle, CapKind, Rights};
        let map = nomad::mem::mem_map_range_pinned(
            CapHandle(cap as usize),
            CapKind::Ref,
            CapHandle(self.as_cap as usize),
            CapKind::Ref,
            SCRATCH as usize,
            Rights::WRITE,
            0,
            1,
        );
        if let nomad::SysResult::Err(_) = map {
            return Err(E_BAD_ARGS);
        }
        // SAFETY: as read_frame — bytes fits buf_len fits the page.
        unsafe {
            let dst = core::slice::from_raw_parts_mut(SCRATCH as *mut u8, buf_len);
            dst[..bytes.len()].copy_from_slice(bytes);
        }
        let _ = nomad::mem::mem_unmap_kind(
            CapHandle(self.as_cap as usize),
            CapKind::Ref,
            SCRATCH as usize,
            4096,
        );
        Ok(())
    }

    fn release(&mut self, cap: u64) {
        let _ = nomad::cap::cap_destroy(nomad::cap::CapHandle(cap as usize));
    }

    fn wake(&mut self, cap: u64) -> bool {
        let sent = nomad::ipc::ipc_try_send(nomad::caps::handle_of(cap), nomad::caps::kind_of(cap), 1);
        !matches!(sent, nomad::SysResult::Err(nomad::abi::code::IPC_CLOSED))
    }

    fn keep_config(&mut self, bytes: &[u8]) -> bool {
        self.store.as_mut().is_some_and(|s| s.save(bytes).is_ok())
    }
}

// ---------------------------------------------------------------------------
// The handler (the session model's request wing)
// ---------------------------------------------------------------------------

/// The NSOCK request handler: one `poll_once` dispatch, the plane
/// under it. The borrow is per-dispatch (the main loop owns the
/// interface and polls it between dispatches).
pub struct SocketsHandler<'a, 's, I: FrameIo> {
    /// The socket table.
    pub plane: &'a mut SocketPlane,
    /// The shared socket set (the interface polls the same set; its
    /// own storage lifetime is the set's, not the borrow's).
    pub set: &'a mut SocketSet<'s>,
    /// The frame IO seam.
    pub io: &'a mut I,
    /// The interface context (the stream dial's connect needs it —
    /// the interface's own source-address pick; the borrow is the
    /// same per-dispatch discipline as the set's).
    pub cx: &'a mut smoltcp::iface::Context,
}

impl<I: FrameIo> SocketsHandler<'_, '_, I> {
    /// The v6 holder words: the process manager's door only; apps are
    /// named by pid (32 bits in GIVE's packed word).
    fn manager(&mut self, badge: u64, req: &Request) -> Reply {
        if badge != NET_MANAGER_BRAND {
            return Reply::err(req.tag, E_REFUSED);
        }
        let app = |pid: u64| (pid != 0 && pid <= 0xFFFF_FFFF).then(|| net_app_badge(pid));
        let done = match req.op {
            NS_OP_GIVE => match (app(req.a1 & 0xFFFF_FFFF), app(req.a1 >> 32)) {
                (Some(src), Some(dst)) if src != dst => self.plane.give(src, req.a0, dst),
                _ => Err(E_BAD_ARGS),
            },
            NS_OP_CLONE => match (app(req.a0), app(req.a1)) {
                (Some(src), Some(dst)) if src != dst => self.plane.clone_holder(src, dst),
                _ => Err(E_BAD_ARGS),
            },
            NS_OP_KEEP => match app(req.a0) {
                Some(owner) => self.plane.keep(self.set, owner, req.a1),
                None => Err(E_BAD_ARGS),
            },
            _ => match app(req.a0) {
                Some(owner) => {
                    self.plane.drop_owner(self.set, owner);
                    Ok(())
                }
                None => Err(E_BAD_ARGS),
            },
        };
        match done {
            Ok(()) => Reply::ok(req.tag, 0, 0),
            Err(code) => Reply::err(req.tag, code),
        }
    }

    /// `CONFIG_GET`, `CONFIG_SET` (v7).
    fn configuration(&mut self, badge: u64, req: &Request, frame: u64) -> Reply {
        if frame == nomad::wire::VOID_CAP || frame == 0 {
            return Reply::err(req.tag, E_BAD_ARGS);
        }
        if req.op == NS_OP_CONFIG_GET {
            if req.a0 < NET_STATE_BYTES as u64 {
                return Reply::err(req.tag, E_TOO_SMALL);
            }
            let state = self.plane.net.encode();
            return match self.io.write_frame(frame, state.len(), &state) {
                Ok(()) => Reply::ok(req.tag, 0, 0),
                Err(code) => Reply::err(req.tag, code),
            };
        }
        if !is_config_badge(badge) {
            return Reply::err(req.tag, E_DENIED);
        }
        if req.a0 != NET_CONFIG_BYTES as u64 {
            return Reply::err(req.tag, E_BAD_ARGS);
        }
        let mut bytes = [0; NET_CONFIG_BYTES];
        if let Err(code) = self.io.read_frame(frame, NET_CONFIG_BYTES, &mut bytes) {
            return Reply::err(req.tag, code);
        }
        let Some(config) = NetConfig::decode(&bytes) else {
            return Reply::err(req.tag, E_BAD_ARGS);
        };
        let kept = self.io.keep_config(&bytes);
        self.plane.net.config = config;
        self.plane.net.flags = self.plane.net.flags & !NET_STATE_KEPT | if kept { NET_STATE_KEPT } else { 0 };
        self.plane.wanted = Some(config);
        Reply::ok(req.tag, kept as u64, 0)
    }

    fn release_caps(&mut self, caps: [u64; 4]) {
        for cap in caps {
            if cap != nomad::wire::VOID_CAP && cap != 0 {
                self.io.release(cap);
            }
        }
    }
}

impl<'a, 's, I: FrameIo> nomad::server::Handler for SocketsHandler<'a, 's, I> {
    fn disconnected(&mut self, badge: u64) {
        // An app's sockets are the manager's to end (its DROP, KEEP):
        // the session of an execve'd image, or of a child that never
        // connected, says nothing about them. Others end here.
        if is_app_badge(badge) {
            self.plane.drop_lookups(self.set, badge);
        } else {
            self.plane.drop_owner(self.set, badge);
        }
        if let Some(cap) = self.plane.take_wake(badge) {
            self.io.release(cap);
        }
    }

    /// The plane has no one-way words, but their caps are ours to drop.
    fn notify(&mut self, _badge: u64, _data: [u64; 4], caps: [u64; 4]) {
        self.release_caps(caps);
    }

    fn request(&mut self, badge: u64, data: [u64; 4], mut caps: [u64; 4]) -> nomad::server::Reply {
        let req = Request::decode(&data);
        let reply = match req.op {
            NS_OP_CONFIG_GET | NS_OP_CONFIG_SET => self.configuration(badge, &req, caps[0]),
            // The configurator's door is for that alone: sockets take `net`.
            _ if is_config_badge(badge) => Reply::err(req.tag, E_DENIED),
            NS_OP_GIVE | NS_OP_CLONE | NS_OP_KEEP | NS_OP_DROP => self.manager(badge, &req),
            NS_OP_SET_WAKE if caps[0] != nomad::wire::VOID_CAP && caps[0] != 0 => {
                let lane = core::mem::replace(&mut caps[0], nomad::wire::VOID_CAP);
                if let Some(old) = self.plane.set_wake(self.set, badge, lane) {
                    self.io.release(old);
                }
                Reply::ok(req.tag, 0, 0)
            }
            NS_OP_SET_WAKE => Reply::err(req.tag, E_BAD_ARGS),
            NS_OP_DIAL => {
                let dst_port = req.a1 & 0xFFFF_FFFF;
                let src_port = req.a1 >> 32;
                match self.plane.dial(self.set, badge, req.a0, dst_port, src_port) {
                    Ok(handle) => Reply::ok(req.tag, handle, 0),
                    Err(c) => Reply::err(req.tag, c),
                }
            }
            NS_OP_SEND => {
                if caps[0] == nomad::wire::VOID_CAP {
                    Reply::err(req.tag, E_BAD_ARGS)
                } else {
                    match self
                        .plane
                        .send(self.set, self.io, badge, req.a0, req.a1, caps[0])
                    {
                        Ok(()) => Reply::ok(req.tag, 0, 0),
                        Err(c) => Reply::err(req.tag, c),
                    }
                }
            }
            NS_OP_RECV => {
                if caps[0] == nomad::wire::VOID_CAP {
                    Reply::err(req.tag, E_BAD_ARGS)
                } else {
                    // The reply: len, then src_ip | src_port<<32.
                    match self
                        .plane
                        .recv(self.set, self.io, badge, req.a0, req.a1, caps[0])
                    {
                        Ok((len, src_ip, src_port)) => {
                            Reply::ok(req.tag, len, recv_src(src_ip, src_port))
                        }
                        Err(c) => Reply::err(req.tag, c),
                    }
                }
            }
            NS_OP_CLOSE => match self.plane.close(self.set, badge, req.a0) {
                Ok(()) => Reply::ok(req.tag, 0, 0),
                Err(c) => Reply::err(req.tag, c),
            },
            NS_OP_POLL => match self.plane.poll(self.set, badge, req.a0) {
                Ok(ready) => Reply::ok(req.tag, ready as u64, 0),
                Err(c) => Reply::err(req.tag, c),
            },
            // The v2 server wing: a server's own door, then the
            // reply aimed at whoever asked.
            NS_OP_LISTEN => match self.plane.listen(self.set, badge, req.a0) {
                Ok(handle) => Reply::ok(req.tag, handle, 0),
                Err(c) => Reply::err(req.tag, c),
            },
            NS_OP_SEND_TO => {
                if caps[0] == nomad::wire::VOID_CAP {
                    Reply::err(req.tag, E_BAD_ARGS)
                } else {
                    let len = send_to_len(req.a1);
                    let src = send_to_src(req.a1);
                    match self
                        .plane
                        .send_to(self.set, self.io, badge, req.a0, len, src, caps[0])
                    {
                        Ok(()) => Reply::ok(req.tag, 0, 0),
                        Err(c) => Reply::err(req.tag, c),
                    }
                }
            }
            // The v3 stream wing (TCP): the same four slots, the
            // stream's own words (the partial-take send, the EOF
            // recv, the accept's peer).
            NS_OP_STREAM_DIAL => {
                let dst_port = req.a1 & 0xFFFF_FFFF;
                let src_port = req.a1 >> 32;
                match self
                    .plane
                    .stream_dial(self.cx, self.set, badge, req.a0, dst_port, src_port)
                {
                    Ok(handle) => Reply::ok(req.tag, handle, 0),
                    Err(c) => Reply::err(req.tag, c),
                }
            }
            NS_OP_STREAM_LISTEN => match self.plane.stream_listen(self.set, badge, req.a0) {
                Ok(handle) => Reply::ok(req.tag, handle, 0),
                Err(c) => Reply::err(req.tag, c),
            },
            NS_OP_STREAM_ACCEPT => match self.plane.stream_accept(self.set, badge, req.a0) {
                Ok((handle, peer)) => Reply::ok(req.tag, handle, peer),
                Err(c) => Reply::err(req.tag, c),
            },
            NS_OP_STREAM_SEND => {
                if caps[0] == nomad::wire::VOID_CAP {
                    Reply::err(req.tag, E_BAD_ARGS)
                } else {
                    match self
                        .plane
                        .stream_send(self.set, self.io, badge, req.a0, req.a1, caps[0])
                    {
                        Ok(took) => Reply::ok(req.tag, took, 0),
                        Err(c) => Reply::err(req.tag, c),
                    }
                }
            }
            NS_OP_STREAM_RECV => {
                if caps[0] == nomad::wire::VOID_CAP {
                    Reply::err(req.tag, E_BAD_ARGS)
                } else {
                    match self
                        .plane
                        .stream_recv(self.set, self.io, badge, req.a0, req.a1, caps[0])
                    {
                        Ok(len) => Reply::ok(req.tag, len, 0),
                        Err(c) => Reply::err(req.tag, c),
                    }
                }
            }
            NS_OP_STREAM_STATE => match self.plane.stream_state(self.set, badge, req.a0) {
                Ok((state, ready)) => Reply::ok(req.tag, state, ready),
                Err(c) => Reply::err(req.tag, c),
            },
            // The v4 resolver + interface wing.
            NS_OP_DNS_START => {
                if caps[0] == nomad::wire::VOID_CAP {
                    Reply::err(req.tag, E_BAD_ARGS)
                } else {
                    match self.plane.dns_start(self.cx, self.set, self.io, badge, req.a0, caps[0]) {
                        Ok(handle) => Reply::ok(req.tag, handle, 0),
                        Err(c) => Reply::err(req.tag, c),
                    }
                }
            }
            NS_OP_DNS_POLL => match self.plane.dns_poll(self.set, badge, req.a0) {
                Ok((n, ip)) => Reply::ok(req.tag, n, ip),
                Err(c) => Reply::err(req.tag, c),
            },
            NS_OP_IFACE_INFO => {
                let (r0, r1) = self.plane.iface_info();
                Reply::ok(req.tag, r0, r1)
            }
            _ => Reply::err(req.tag, E_BAD_OPCODE),
        };
        // Every conveyed REF is ours now (moved by the client's train),
        // the ones no opcode asks for too: release them all, or a client
        // fills this server's cap table.
        self.release_caps(caps);
        nomad::server::Reply::Sync {
            r0: reply.status,
            data: reply.data(),
            caps: [nomad::wire::VOID_CAP; 4],
        }
    }
}

// ---------------------------------------------------------------------------
// Host tests: the real smoltcp stack on a loopback cable, the plane
// pure over it (the fake frame IO is the only stand-in).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use nomad::server::Handler;
    use smoltcp::iface::{Config, Interface};
    use smoltcp::phy::{Loopback, Medium};
    use smoltcp::time::Instant;
    use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr, Ipv4Address};
    use std::collections::BTreeMap;

    /// The frame-IO book: cap id → bytes (the host stand-in for the
    /// scratch page).
    struct FakeIo {
        frames: BTreeMap<u64, std::vec::Vec<u8>>,
        fails: bool,
        released: std::vec::Vec<u64>,
        woken: std::vec::Vec<u64>,
        closed: std::vec::Vec<u64>,
        /// The file the configuration goes to, when there is one.
        kept: Option<std::vec::Vec<u8>>,
    }

    impl FakeIo {
        fn new() -> Self {
            Self {
                frames: BTreeMap::new(),
                fails: false,
                released: std::vec::Vec::new(),
                woken: std::vec::Vec::new(),
                closed: std::vec::Vec::new(),
                kept: None,
            }
        }

        fn put(&mut self, cap: u64, bytes: &[u8]) {
            self.frames.insert(cap, bytes.to_vec());
        }
    }

    impl FrameIo for FakeIo {
        fn keep_config(&mut self, bytes: &[u8]) -> bool {
            self.kept.as_mut().map(|file| *file = bytes.to_vec()).is_some()
        }

        fn wake(&mut self, cap: u64) -> bool {
            self.woken.push(cap);
            !self.closed.contains(&cap)
        }

        fn read_frame(&mut self, cap: u64, len: usize, out: &mut [u8]) -> Result<(), u64> {
            let frame = self.frames.get(&cap).ok_or(E_BAD_ARGS)?;
            if frame.len() < len {
                return Err(E_TOO_SMALL);
            }
            out.copy_from_slice(&frame[..len]);
            if self.fails {
                return Err(E_REFUSED);
            }
            Ok(())
        }

        fn write_frame(&mut self, cap: u64, buf_len: usize, bytes: &[u8]) -> Result<(), u64> {
            let frame = self.frames.get_mut(&cap).ok_or(E_BAD_ARGS)?;
            if frame.len() < buf_len || buf_len < bytes.len() {
                return Err(E_TOO_SMALL);
            }
            frame[..bytes.len()].copy_from_slice(bytes);
            if self.fails {
                return Err(E_REFUSED);
            }
            Ok(())
        }

        fn release(&mut self, cap: u64) {
            self.released.push(cap);
        }
    }

    fn stack() -> (Interface, Loopback, SocketSet<'static>) {
        let mut device = Loopback::new(Medium::Ethernet);
        let config = Config::new(HardwareAddress::Ethernet(EthernetAddress([
            0x02, 0, 0, 0, 0, 1,
        ])));
        let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(192, 168, 0, 1).into(), 24))
                .expect("one address fits");
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(192, 168, 0, 254))
            .expect("the route table has room");
        (iface, device, SocketSet::new(alloc::vec![]))
    }

    fn pump(iface: &mut Interface, device: &mut Loopback, set: &mut SocketSet, n: usize) {
        for i in 0.. {
            iface.poll(Instant::from_millis(i), device, set);
            if i >= n as i64 {
                break;
            }
        }
    }

    #[test]
    fn dial_send_recv_closes_over_the_real_stack() {
        let (mut iface, mut dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();

        // Two lanes: the client 5000 → the server 6000 (the same
        // machine's loopback — the smoke's own shape).
        let client = plane
            .dial(&mut set, 0xAA, ip_pack(192, 168, 0, 1), 6000, 5000)
            .expect("dial");
        let server = plane
            .dial(&mut set, 0xBB, ip_pack(192, 168, 0, 1), 5000, 6000)
            .expect("dial");
        assert_ne!(client, server);

        // Nothing to receive yet: POLL honest, RECV E_EMPTY.
        assert!(!plane.poll(&mut set, 0xBB, server).unwrap());
        assert_eq!(
            plane
                .recv(&mut set, &mut io, 0xBB, server, 1472, 0x40)
                .unwrap_err(),
            E_EMPTY
        );

        // SEND rides the caller's frame; the stack moves it at the
        // next polls (out, then in).
        io.put(0x30, b"HELLO-AUTHR");
        plane
            .send(&mut set, &mut io, 0xAA, client, 11, 0x30)
            .expect("send");
        pump(&mut iface, &mut dev, &mut set, 3);
        assert!(plane.poll(&mut set, 0xBB, server).unwrap());

        // RECV writes the caller's frame and answers the origin.
        io.put(0x40, &alloc::vec![0u8; 1472]);
        let (len, src_ip, src_port) = plane
            .recv(&mut set, &mut io, 0xBB, server, 1472, 0x40)
            .expect("recv");
        assert_eq!(len, 11);
        assert_eq!(io.frames[&0x40][..11], b"HELLO-AUTHR"[..]);
        assert_eq!((src_ip, src_port), (ip_pack(192, 168, 0, 1), 5000));

        // CLOSE releases the lane: the handle is nobody's.
        plane.close(&mut set, 0xBB, server).expect("close");
        assert_eq!(
            plane.poll(&mut set, 0xBB, server).unwrap_err(),
            E_BAD_HANDLE
        );
        plane.close(&mut set, 0xAA, client).expect("close");
    }

    /// SET_WAKE: a pass of the stack that brings a client something
    /// rings its lane; what its own requests change does not; a closed
    /// lane is dropped; the handler keeps the lane cap and releases the
    /// one it replaces.
    #[test]
    fn the_stack_rings_the_clients_it_changed() {
        let (mut iface, mut dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();
        let client = plane.dial(&mut set, 0xAA, ip_pack(192, 168, 0, 1), 6000, 5000).unwrap();
        let server = plane.dial(&mut set, 0xBB, ip_pack(192, 168, 0, 1), 5000, 6000).unwrap();
        assert_eq!(plane.set_wake(&mut set, 0xAA, 0x901), None);
        assert_eq!(plane.set_wake(&mut set, 0xBB, 0x902), None);

        io.put(0x30, b"ping");
        plane.send(&mut set, &mut io, 0xAA, client, 4, 0x30).unwrap();
        plane.settle(&set);
        pump(&mut iface, &mut dev, &mut set, 3);
        plane.ring(&set, &mut io, true);
        assert_eq!(io.woken, [0x902]);

        // The server takes the datagram: its own doing, no word.
        io.put(0x40, &alloc::vec![0u8; 1472]);
        plane.recv(&mut set, &mut io, 0xBB, server, 1472, 0x40).unwrap();
        plane.settle(&set);
        pump(&mut iface, &mut dev, &mut set, 1);
        plane.ring(&set, &mut io, false);
        assert_eq!(io.woken, [0x902]);

        // A closed lane goes, and its cap is released.
        io.closed.push(0x902);
        io.put(0x30, b"pong");
        plane.send(&mut set, &mut io, 0xAA, client, 4, 0x30).unwrap();
        plane.settle(&set);
        pump(&mut iface, &mut dev, &mut set, 3);
        plane.ring(&set, &mut io, true);
        assert!(io.released.contains(&0x902));
        assert_eq!(plane.take_wake(0xBB), None);

        // The handler: SET_WAKE keeps the lane, a second one replaces it.
        let mut cx = iface.context();
        let mut handler = SocketsHandler { plane: &mut plane, set: &mut set, io: &mut io, cx: &mut cx };
        let caps = [0x903, nomad::wire::VOID_CAP, nomad::wire::VOID_CAP, nomad::wire::VOID_CAP];
        let reply = handler.request(0xAA, Request::set_wake(5).data(), caps);
        assert!(matches!(reply, nomad::server::Reply::Sync { r0: NS_OK, .. }));
        assert!(handler.io.released.contains(&0x901));
        assert!(!handler.io.released.contains(&0x903));
        handler.disconnected(0xAA);
        assert!(handler.io.released.contains(&0x903));
    }

    /// The v3 stream wing over the REAL stack: a client dials a
    /// server's door, the handshake lands at the polls, ACCEPT takes
    /// the connection (the door re-arms under the same port — a SECOND
    /// dial lands on the fresh listener), the send/recv words ride the
    /// lane both ways, the state words answer the lifecycle.
    #[test]
    fn the_stream_wing_dials_listens_accepts_and_echoes() {
        let (mut iface, mut dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();
        // The server's door first (port 7 — the smoke's own).
        let door = plane.stream_listen(&mut set, 0xBB, 7).expect("listen");
        // Nothing to accept yet: the honest empty word.
        assert_eq!(
            plane.stream_accept(&mut set, 0xBB, door).unwrap_err(),
            E_EMPTY
        );
        // The client dials: the state is CONNECTING first, then the
        // polls drive the handshake home.
        let client = plane
            .stream_dial(
                iface.context(),
                &mut set,
                0xAA,
                ip_pack(192, 168, 0, 1),
                7,
                5000,
            )
            .expect("dial");
        let (state, _) = plane.stream_state(&mut set, 0xAA, client).unwrap();
        assert_eq!(state, STREAM_CONNECTING);
        pump(&mut iface, &mut dev, &mut set, 4);
        let (state, ready) = plane.stream_state(&mut set, 0xAA, client).unwrap();
        assert_eq!(state, STREAM_ESTABLISHED);
        // Nothing has arrived yet: READABLE is honestly 0 (the ABI's
        // own word — "a RECV would answer bytes").
        assert_eq!(ready, STREAM_WRITABLE);
        // The accept: the accepted lane under a fresh id, the peer's
        // packed address rides the answer, the door stays open.
        let (accepted, peer) = plane.stream_accept(&mut set, 0xBB, door).expect("accept");
        assert_ne!(accepted, door);
        assert_eq!(accept_peer_ip(peer), ip_pack(192, 168, 0, 1));
        assert_eq!(accept_peer_port(peer), 5000);
        // The client sends; the polls move it; the accepted lane takes
        // it out whole.
        io.put(0x30, b"TCP-ON-NOMAD");
        let took = plane
            .stream_send(&mut set, &mut io, 0xAA, client, 12, 0x30)
            .expect("send");
        assert_eq!(took, 12);
        pump(&mut iface, &mut dev, &mut set, 4);
        io.put(0x40, &alloc::vec![0u8; 64]);
        let n = plane
            .stream_recv(&mut set, &mut io, 0xBB, accepted, 64, 0x40)
            .expect("recv");
        assert_eq!(n, 12);
        assert_eq!(&io.frames[&0x40][..12], b"TCP-ON-NOMAD");
        // The return lane: the accepted end sends, the client recvs.
        io.put(0x50, b"ACK");
        assert_eq!(
            plane
                .stream_send(&mut set, &mut io, 0xBB, accepted, 3, 0x50)
                .unwrap(),
            3
        );
        pump(&mut iface, &mut dev, &mut set, 4);
        io.put(0x60, &alloc::vec![0u8; 64]);
        assert_eq!(
            plane
                .stream_recv(&mut set, &mut io, 0xAA, client, 64, 0x60)
                .unwrap(),
            3
        );
        assert_eq!(&io.frames[&0x60][..3], b"ACK");
        // The walls: a datagram verb on a stream lane, a stream verb
        // on the door, another badge's stream.
        assert_eq!(
            plane
                .stream_recv(&mut set, &mut io, 0xBB, door, 64, 0x60)
                .unwrap_err(),
            E_NOT_STREAM
        );
        assert_eq!(
            plane.stream_state(&mut set, 0xCC, accepted).unwrap_err(),
            E_BAD_HANDLE
        );
        // The door re-armed: a SECOND dial lands on the fresh listener.
        let client2 = plane
            .stream_dial(
                iface.context(),
                &mut set,
                0xCC,
                ip_pack(192, 168, 0, 1),
                7,
                5001,
            )
            .expect("dial two");
        pump(&mut iface, &mut dev, &mut set, 4);
        let (accepted2, peer2) = plane
            .stream_accept(&mut set, 0xBB, door)
            .expect("accept two");
        assert_eq!(accept_peer_port(peer2), 5001);
        // The accepted lane is the DOOR owner's (the accept's own
        // badge), never the dialer's.
        assert_eq!(
            plane.stream_state(&mut set, 0xBB, accepted2).unwrap().0,
            STREAM_ESTABLISHED
        );
        // The close releases the lanes (both planes' own word).
        plane.stream_state(&mut set, 0xAA, client).unwrap();
        plane.close(&mut set, 0xAA, client).expect("close client");
        plane
            .close(&mut set, 0xCC, client2)
            .expect("close client two");
        plane
            .close(&mut set, 0xBB, accepted)
            .expect("close accepted");
        plane
            .close(&mut set, 0xBB, accepted2)
            .expect("close accepted two");
        plane.close(&mut set, 0xBB, door).expect("close door");
    }

    #[test]
    fn the_lane_walls_hold() {
        let (_iface, _dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();
        let a = plane
            .dial(&mut set, 0xAA, ip_pack(192, 168, 0, 1), 6000, 5000)
            .expect("dial");
        // Another badge's handle is as good as no handle.
        assert_eq!(plane.poll(&mut set, 0xCC, a).unwrap_err(), E_BAD_HANDLE);
        // Zero ports refuse; the range check is the wire's own rule.
        assert_eq!(
            plane
                .dial(&mut set, 0xAA, ip_pack(10, 0, 0, 1), 0, 5000)
                .unwrap_err(),
            E_BAD_ARGS
        );
        assert_eq!(
            plane
                .dial(&mut set, 0xAA, ip_pack(10, 0, 0, 1), 6000, 0x1_0000)
                .unwrap_err(),
            E_BAD_ARGS
        );
        // Size walls: SEND above the ceiling, RECV with a zero
        // buffer, SEND of nothing.
        io.put(0x30, &alloc::vec![0u8; 1500]);
        assert_eq!(
            plane
                .send(&mut set, &mut io, 0xAA, a, 1473, 0x30)
                .unwrap_err(),
            E_TOO_LARGE
        );
        assert_eq!(
            plane.send(&mut set, &mut io, 0xAA, a, 0, 0x30).unwrap_err(),
            E_BAD_ARGS
        );
        assert_eq!(
            plane.recv(&mut set, &mut io, 0xAA, a, 0, 0x40).unwrap_err(),
            E_BAD_ARGS
        );
        // A frame the seam cannot read refuses the whole transfer.
        assert_eq!(
            plane.send(&mut set, &mut io, 0xAA, a, 4, 0x99).unwrap_err(),
            E_BAD_ARGS
        );
    }

    #[test]
    fn the_handler_shapes_the_wire() {
        let (mut iface, _dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();
        io.put(0x30, b"KRB-AS-REQ");
        let mut handler = SocketsHandler {
            plane: &mut plane,
            set: &mut set,
            io: &mut io,
            cx: iface.context(),
        };

        // DIAL through the handler: the reply rides tag/status.
        let reply = handler.request(
            0xAA,
            Request::dial(0x77, ip_pack(192, 168, 0, 1), 6000, 5000).data(),
            [nomad::wire::VOID_CAP; 4],
        );
        let word = match reply {
            nomad::server::Reply::Sync { r0, data, .. } => {
                assert_eq!(r0, NS_OK);
                data
            }
            _ => panic!("the reply must be sync"),
        };
        assert_eq!(word[0], 0x77, "the tag echoes");
        assert_eq!(word[1], NS_OK, "the status rides second");
        let handle = word[2];
        assert_ne!(handle, 0);

        // SEND through the handler (the frame cap rides the train).
        let reply = handler.request(
            0xAA,
            Request::send(0x78, handle, 10).data(),
            [
                0x30,
                nomad::wire::VOID_CAP,
                nomad::wire::VOID_CAP,
                nomad::wire::VOID_CAP,
            ],
        );
        match reply {
            nomad::server::Reply::Sync { r0, data, .. } => {
                assert_eq!((r0, data[0], data[1]), (NS_OK, 0x78, NS_OK));
            }
            _ => panic!("the reply must be sync"),
        }

        // An unknown opcode is the honest refusal, never a drop.
        let reply = handler.request(0xAA, [99, 0x79, 0, 0], [nomad::wire::VOID_CAP; 4]);
        match reply {
            nomad::server::Reply::Sync { r0, data, .. } => {
                assert_eq!((r0, data[0], data[1]), (E_BAD_OPCODE, 0x79, E_BAD_OPCODE));
            }
            _ => panic!("the reply must be sync"),
        }
    }

    #[test]
    fn the_table_is_bounded_and_honest() {
        let (_iface, _dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        // One client fills its share (the table grows past the old 16).
        for i in 0..SOCKETS_PER_CLIENT as u64 {
            plane
                .dial(
                    &mut set,
                    0x100,
                    ip_pack(10, 0, 0, 1),
                    6000,
                    4000 + i as u16 as u64,
                )
                .expect("dial fills");
        }
        // Its next dial refuses (the honest full-share word) …
        assert_eq!(
            plane
                .dial(&mut set, 0x100, ip_pack(10, 0, 0, 1), 6000, 4100)
                .unwrap_err(),
            E_REFUSED
        );
        // … while another client still dials.
        assert!(plane.dial(&mut set, 0x300, ip_pack(10, 0, 0, 1), 6000, 4200).is_ok());
        // A close frees one of the full client's lanes.
        plane.close(&mut set, 0x100, 1).expect("close");
        assert!(
            plane
                .dial(&mut set, 0x100, ip_pack(10, 0, 0, 1), 6000, 4100)
                .is_ok()
        );
    }

    #[test]
    fn a_listen_lane_answers_two_origins() {
        // The v2 server wing over the real stack: one LISTEN door,
        // two clients dialing in from their own lanes — the server
        // RECVs each request (the origin word rides the reply) and
        // SEND_TOs the answer back at exactly that origin.
        let (mut iface, mut dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();

        // The server's door on 8899 (the AUTHR port — the smoke's own
        // shape, the brief's phase-3 word).
        let door = plane.listen(&mut set, 0xBB, 8899).expect("listen");

        // Two clients on their own aimed lanes.
        let alice = plane
            .dial(&mut set, 0xA1, ip_pack(192, 168, 0, 1), 8899, 5001)
            .expect("alice dials");
        let bob = plane
            .dial(&mut set, 0xA2, ip_pack(192, 168, 0, 1), 8899, 5002)
            .expect("bob dials");

        // Alice asks first.
        io.put(0x31, b"REQ-ALICE");
        plane
            .send(&mut set, &mut io, 0xA1, alice, 9, 0x31)
            .expect("alice sends");
        pump(&mut iface, &mut dev, &mut set, 3);
        assert!(plane.poll(&mut set, 0xBB, door).unwrap());
        io.put(0x41, &alloc::vec![0u8; 1472]);
        let (len, src_ip, src_port) = plane
            .recv(&mut set, &mut io, 0xBB, door, 1472, 0x41)
            .expect("the door receives");
        assert_eq!((len, src_ip, src_port), (9, ip_pack(192, 168, 0, 1), 5001));

        // The answer rides the origin word the RECV reply carried.
        io.put(0x51, b"ANSWER-A1");
        plane
            .send_to(
                &mut set,
                &mut io,
                0xBB,
                door,
                9,
                recv_src(src_ip, src_port),
                0x51,
            )
            .expect("send_to the asking origin");
        pump(&mut iface, &mut dev, &mut set, 3);
        io.put(0x61, &alloc::vec![0u8; 1472]);
        let (len, _ip, port) = plane
            .recv(&mut set, &mut io, 0xA1, alice, 1472, 0x61)
            .expect("alice receives");
        assert_eq!(len, 9);
        assert_eq!(port, 8899);
        assert_eq!(&io.frames[&0x61][..9], &b"ANSWER-A1"[..]);

        // Bob asks from his own lane: the same door answers him.
        io.put(0x32, b"REQ-BOB!");
        plane
            .send(&mut set, &mut io, 0xA2, bob, 8, 0x32)
            .expect("bob sends");
        pump(&mut iface, &mut dev, &mut set, 3);
        assert!(plane.poll(&mut set, 0xBB, door).unwrap());
        io.put(0x42, &alloc::vec![0u8; 1472]);
        let (len, src_ip, src_port) = plane
            .recv(&mut set, &mut io, 0xBB, door, 1472, 0x42)
            .expect("the door receives bob's");
        assert_eq!((len, src_ip, src_port), (8, ip_pack(192, 168, 0, 1), 5002));
        io.put(0x52, b"ANSWER-B");
        plane
            .send_to(
                &mut set,
                &mut io,
                0xBB,
                door,
                8,
                recv_src(src_ip, src_port),
                0x52,
            )
            .expect("send_to bob's origin");
        pump(&mut iface, &mut dev, &mut set, 3);
        io.put(0x62, &alloc::vec![0u8; 1472]);
        let (len, _ip, port) = plane
            .recv(&mut set, &mut io, 0xA2, bob, 1472, 0x62)
            .expect("bob receives");
        assert_eq!(len, 8);
        assert_eq!(port, 8899);
        assert_eq!(&io.frames[&0x62][..8], &b"ANSWER-B"[..]);

        // The mix wall: SEND on a listen lane, SEND_TO on an aimed
        // lane — both refuse (the v2 wing's own discipline).
        io.put(0x33, b"NO-DOOR-SEND");
        assert_eq!(
            plane
                .send(&mut set, &mut io, 0xBB, door, 12, 0x33)
                .unwrap_err(),
            E_BAD_ARGS
        );
        let origin = recv_src(ip_pack(192, 168, 0, 1), 5001);
        assert_eq!(
            plane
                .send_to(&mut set, &mut io, 0xA1, alice, 8, origin, 0x52)
                .unwrap_err(),
            E_BAD_ARGS
        );
        // The listen wall's own refusals: a zero port, an
        // out-of-range port.
        assert_eq!(plane.listen(&mut set, 0xCC, 0).unwrap_err(), E_BAD_ARGS);
        assert_eq!(
            plane.listen(&mut set, 0xCC, 0x1_0000).unwrap_err(),
            E_BAD_ARGS
        );
    }

    #[test]
    fn the_listen_wing_rides_the_handler() {
        // The v2 words through the dispatch: LISTEN answers a
        // handle, SEND_TO rides the frame cap train — the same
        // discipline every word of the plane rides.
        let (mut iface, _dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();
        io.put(0x30, b"KRB-ERROR");
        let mut handler = SocketsHandler {
            plane: &mut plane,
            set: &mut set,
            io: &mut io,
            cx: iface.context(),
        };

        // LISTEN through the handler.
        let reply = handler.request(
            0xBB,
            Request::listen(0x81, 88).data(),
            [nomad::wire::VOID_CAP; 4],
        );
        let handle = match reply {
            nomad::server::Reply::Sync { r0, data, .. } => {
                assert_eq!((r0, data[0], data[1]), (NS_OK, 0x81, NS_OK));
                assert_ne!(data[2], 0, "the handle rides the third word");
                data[2]
            }
            _ => panic!("the reply must be sync"),
        };

        // SEND_TO through the handler (the frame cap rides the
        // train; the packed word carries the length and the origin).
        let origin = recv_src(ip_pack(192, 168, 0, 1), 5001);
        let reply = handler.request(
            0xBB,
            Request::send_to(0x82, handle, 9, origin).data(),
            [
                0x30,
                nomad::wire::VOID_CAP,
                nomad::wire::VOID_CAP,
                nomad::wire::VOID_CAP,
            ],
        );
        match reply {
            nomad::server::Reply::Sync { r0, data, .. } => {
                assert_eq!((r0, data[0], data[1]), (NS_OK, 0x82, NS_OK));
            }
            _ => panic!("the reply must be sync"),
        }

        // A SEND_TO without the frame cap refuses at the handler's
        // own door (the wire's cap discipline).
        let reply = handler.request(
            0xBB,
            Request::send_to(0x83, handle, 9, origin).data(),
            [nomad::wire::VOID_CAP; 4],
        );
        match reply {
            nomad::server::Reply::Sync { r0, data, .. } => {
                assert_eq!((r0, data[1]), (E_BAD_ARGS, E_BAD_ARGS));
            }
            _ => panic!("the reply must be sync"),
        }
    }

    /// Regression (2026-12-11): the row index is not the id. Before the
    /// fix `find` read `entries[id - 1]`, so after any CLOSE the next
    /// socket landed in the freed row under a fresh id and every later
    /// verb on it answered E_BAD_HANDLE (or hit another lane's row).
    #[test]
    fn a_closed_row_reused_keeps_the_fresh_id_reachable() {
        let (mut iface, mut dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();
        let a = plane.dial(&mut set, 0xAA, ip_pack(192, 168, 0, 1), 6000, 5000).unwrap();
        plane.close(&mut set, 0xAA, a).unwrap();
        let b = plane.dial(&mut set, 0xAA, ip_pack(192, 168, 0, 1), 6000, 5001).unwrap();
        assert_ne!(a, b, "ids are never reused");
        let server = plane.listen(&mut set, 0xBB, 6000).unwrap();
        io.put(0x30, b"AGAIN");
        plane.send(&mut set, &mut io, 0xAA, b, 5, 0x30).expect("send on the reused row");
        pump(&mut iface, &mut dev, &mut set, 3);
        io.put(0x40, &alloc::vec![0u8; 64]);
        let (n, _, port) = plane.recv(&mut set, &mut io, 0xBB, server, 64, 0x40).unwrap();
        assert_eq!((n, port), (5, 5001));
        // The stale id stays dead.
        assert_eq!(plane.poll(&mut set, 0xAA, a).unwrap_err(), E_BAD_HANDLE);
    }

    /// The datagram verbs refuse a TCP lane (no typed-socket panic) and
    /// a listening TCP door answers its readiness through STATE.
    #[test]
    fn datagram_verbs_refuse_tcp_and_the_door_reports_readiness() {
        let (mut iface, mut dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();
        let door = plane.stream_listen(&mut set, 0xBB, 7).unwrap();
        io.put(0x30, b"X");
        io.put(0x40, &alloc::vec![0u8; 64]);
        assert_eq!(plane.poll(&mut set, 0xBB, door).unwrap_err(), E_NOT_STREAM);
        assert_eq!(plane.send(&mut set, &mut io, 0xBB, door, 1, 0x30).unwrap_err(), E_NOT_STREAM);
        assert_eq!(
            plane.send_to(&mut set, &mut io, 0xBB, door, 1, recv_src(ip_pack(192, 168, 0, 1), 9), 0x30).unwrap_err(),
            E_NOT_STREAM
        );
        assert_eq!(plane.recv(&mut set, &mut io, 0xBB, door, 64, 0x40).unwrap_err(), E_NOT_STREAM);
        assert_eq!(plane.stream_state(&mut set, 0xBB, door).unwrap(), (STREAM_CONNECTING, 0));
        let _c = plane
            .stream_dial(iface.context(), &mut set, 0xAA, ip_pack(192, 168, 0, 1), 7, 5000)
            .unwrap();
        pump(&mut iface, &mut dev, &mut set, 4);
        assert_eq!(
            plane.stream_state(&mut set, 0xBB, door).unwrap(),
            (STREAM_ESTABLISHED, STREAM_READABLE)
        );
        let (acc, _) = plane.stream_accept(&mut set, 0xBB, door).unwrap();
        assert_ne!(acc, door);
        assert_eq!(plane.stream_state(&mut set, 0xBB, door).unwrap(), (STREAM_CONNECTING, 0));
    }

    const HOME: u64 = ip_pack(192, 168, 0, 1);

    /// The stack, the plane and a clock, run as the main loop runs them.
    struct World {
        iface: Interface,
        dev: Loopback,
        set: SocketSet<'static>,
        plane: SocketPlane,
        io: FakeIo,
        ms: i64,
    }

    impl World {
        fn new() -> Self {
            let (iface, dev, set) = stack();
            let mut io = FakeIo::new();
            io.put(0x40, &alloc::vec![0u8; 4096]);
            Self { iface, dev, set, plane: SocketPlane::new(), io, ms: 0 }
        }

        /// `turns` loop turns, `step` milliseconds apart.
        fn run(&mut self, turns: usize, step: i64) {
            for _ in 0..turns {
                self.ms += step;
                let now = Instant::from_millis(self.ms);
                self.iface.poll(now, &mut self.dev, &mut self.set);
                self.plane.tick(&mut self.set, now);
            }
        }

        fn dial(&mut self, owner: u64, dst: u64, port: u64, src: u64) -> Result<u64, u64> {
            self.plane.stream_dial(self.iface.context(), &mut self.set, owner, dst, port, src)
        }

        fn send(&mut self, owner: u64, lane: u64, bytes: &[u8]) -> u64 {
            self.io.put(0x30, bytes);
            self.plane
                .stream_send(&mut self.set, &mut self.io, owner, lane, bytes.len() as u64, 0x30)
                .unwrap()
        }

        fn recv(&mut self, owner: u64, lane: u64) -> Result<std::vec::Vec<u8>, u64> {
            let n = self.plane.stream_recv(&mut self.set, &mut self.io, owner, lane, 4096, 0x40)?;
            Ok(self.io.frames[&0x40][..n as usize].to_vec())
        }

        fn state(&mut self, owner: u64, lane: u64) -> u64 {
            self.plane.stream_state(&mut self.set, owner, lane).unwrap().0
        }

        fn sockets(&self) -> usize {
            self.set.iter().count()
        }
    }

    /// Regression (2026-12-14): CLOSE removed the socket at once, so the
    /// queued bytes were lost and the peer never saw a FIN.
    #[test]
    fn a_close_delivers_the_data_and_the_fin() {
        let mut w = World::new();
        let door = w.plane.stream_listen(&mut w.set, 0xBB, 80).unwrap();
        let client = w.dial(0xAA, HOME, 80, 5000).unwrap();
        w.run(6, 1);
        let (lane, _) = w.plane.stream_accept(&mut w.set, 0xBB, door).unwrap();
        assert_eq!(w.send(0xAA, client, b"LAST"), 4);
        w.plane.close(&mut w.set, 0xAA, client).unwrap();
        assert_eq!(w.plane.stream_state(&mut w.set, 0xAA, client).unwrap_err(), E_BAD_HANDLE);
        w.run(20, 5);
        assert_eq!(w.recv(0xBB, lane).unwrap(), b"LAST");
        assert_eq!(w.recv(0xBB, lane).unwrap(), b"", "the FIN reads as EOF");
        // The other side closes too: both sockets leave the set.
        w.plane.close(&mut w.set, 0xBB, lane).unwrap();
        w.run(40, 1000);
        assert!(w.plane.lingering.is_empty());
        assert_eq!(w.sockets(), 1, "only the door is left");
    }

    /// A client that died is closed the same way, and a peer that never
    /// answers the FIN does not keep the socket forever.
    #[test]
    fn a_dead_client_lingers_only_so_long() {
        let mut w = World::new();
        let door = w.plane.stream_listen(&mut w.set, 0xBB, 80).unwrap();
        w.dial(0xAA, HOME, 80, 5000).unwrap();
        w.run(6, 1);
        let (lane, _) = w.plane.stream_accept(&mut w.set, 0xBB, door).unwrap();
        w.plane.drop_owner(&mut w.set, 0xAA);
        w.run(20, 5);
        assert_eq!(w.recv(0xBB, lane).unwrap(), b"");
        assert_eq!(w.plane.lingering.len(), 1, "the server side never closes its half");
        w.run(70, 1000);
        assert!(w.plane.lingering.is_empty());
        assert_eq!(w.state(0xBB, lane), STREAM_CLOSED);
    }

    /// Regression: a connection reset before ACCEPT left the door's
    /// socket closed, and the door never heard another SYN.
    #[test]
    fn a_reset_before_accept_does_not_kill_the_door() {
        let mut w = World::new();
        let door = w.plane.stream_listen(&mut w.set, 0xBB, 80).unwrap();
        w.dial(0xAA, HOME, 80, 5000).unwrap();
        w.run(6, 1);
        assert_eq!(w.state(0xBB, door), STREAM_ESTABLISHED);
        let dialed = w.plane.entries.iter().flatten().find(|e| e.holders.contains(&0xAA)).unwrap().handle;
        w.set.get_mut::<tcp::Socket>(dialed).abort();
        w.run(6, 1);
        assert_eq!(w.plane.stream_accept(&mut w.set, 0xBB, door).unwrap_err(), E_EMPTY);
        let again = w.dial(0xCC, HOME, 80, 5001).unwrap();
        w.run(6, 1);
        assert_eq!(w.state(0xCC, again), STREAM_ESTABLISHED);
        w.plane.stream_accept(&mut w.set, 0xBB, door).expect("the door still serves");
    }

    /// A half-open connection is not handed out, and does not hold the
    /// door past the handshake timeout.
    #[test]
    fn a_half_open_connection_is_not_accepted() {
        let mut w = World::new();
        let door = w.plane.stream_listen(&mut w.set, 0xBB, 80).unwrap();
        let client = w.dial(0xAA, HOME, 80, 5000).unwrap();
        let dialed = w.plane.entries.iter().flatten().find(|e| e.holders.contains(&0xAA)).unwrap().handle;
        let handle = w.plane.entries.iter().flatten().find(|e| e.id == door).unwrap().handle;
        // Only the SYN crosses; then the dialer vanishes without a word.
        while w.set.get::<tcp::Socket>(handle).state() == tcp::State::Listen {
            w.iface.poll_egress(Instant::from_millis(w.ms), &mut w.dev, &mut w.set);
            w.iface.poll_ingress_single(Instant::from_millis(w.ms), &mut w.dev, &mut w.set);
        }
        assert_eq!(w.set.get::<tcp::Socket>(handle).state(), tcp::State::SynReceived);
        assert_eq!(w.plane.stream_accept(&mut w.set, 0xBB, door).unwrap_err(), E_EMPTY);
        assert_eq!(w.state(0xBB, door), STREAM_CONNECTING);
        let _ = client;
        w.set.remove(dialed);
        w.plane.entries.iter_mut().find(|e| e.as_ref().is_some_and(|e| e.holders.contains(&0xAA))).unwrap().take();
        w.run(30, 1000);
        assert_eq!(w.set.get::<tcp::Socket>(handle).state(), tcp::State::Listen);
    }

    /// A dial nobody answers turns CLOSED; an idle connection does not.
    #[test]
    fn a_silent_peer_fails_the_dial_but_idleness_is_fine() {
        let mut w = World::new();
        w.plane.stream_listen(&mut w.set, 0xBB, 80).unwrap();
        let idle = w.dial(0xAA, HOME, 80, 5000).unwrap();
        // Nobody has this address.
        let lost = w.dial(0xAA, ip_pack(192, 168, 0, 77), 80, 5001).unwrap();
        w.run(6, 1);
        assert_eq!(w.state(0xAA, lost), STREAM_CONNECTING);
        w.run(200, 1000);
        assert_eq!(w.state(0xAA, lost), STREAM_CLOSED);
        assert_eq!(w.state(0xAA, idle), STREAM_ESTABLISHED);
    }

    /// Regression: two clients could hold one port, and the first in the
    /// set took the other's packets.
    #[test]
    fn a_port_has_one_holder() {
        let mut w = World::new();
        let held = w.plane.dial(&mut w.set, 0xAA, HOME, 6000, 4465).unwrap();
        assert_eq!(w.plane.dial(&mut w.set, 0xEE, HOME, 9, 4465).unwrap_err(), E_IN_USE);
        assert_eq!(w.plane.listen(&mut w.set, 0xEE, 4465).unwrap_err(), E_IN_USE);
        w.plane.close(&mut w.set, 0xAA, held).unwrap();
        w.plane.listen(&mut w.set, 0xEE, 4465).expect("free again");
        // TCP ports are their own space.
        w.plane.stream_listen(&mut w.set, 0xBB, 4465).unwrap();
        assert_eq!(w.plane.stream_listen(&mut w.set, 0xEE, 4465).unwrap_err(), E_IN_USE);
        w.plane.reserved_tcp = Some(7);
        assert_eq!(w.plane.stream_listen(&mut w.set, 0xEE, 7).unwrap_err(), E_IN_USE);
        w.dial(0xAA, HOME, 4465, 5000).unwrap();
        assert_eq!(w.dial(0xEE, HOME, 4465, 5000).unwrap_err(), E_IN_USE);
        w.dial(0xEE, HOME, 4466, 5000).expect("another connection from the same port");
    }

    /// An aimed lane hears only its destination; its buffer may be
    /// larger than a datagram.
    #[test]
    fn an_aimed_lane_ignores_strangers() {
        let mut w = World::new();
        let lane = w.plane.dial(&mut w.set, 0xAA, HOME, 6000, 5000).unwrap();
        let peer = w.plane.dial(&mut w.set, 0xBB, HOME, 5000, 6000).unwrap();
        let stranger = w.plane.dial(&mut w.set, 0xEE, HOME, 5000, 6666).unwrap();
        w.io.put(0x30, b"FORGED");
        w.plane.send(&mut w.set, &mut w.io, 0xEE, stranger, 6, 0x30).unwrap();
        w.run(4, 1);
        assert!(!w.plane.poll(&mut w.set, 0xAA, lane).unwrap());
        w.plane.send(&mut w.set, &mut w.io, 0xEE, stranger, 6, 0x30).unwrap();
        w.run(4, 1);
        w.io.put(0x31, b"REAL");
        w.plane.send(&mut w.set, &mut w.io, 0xBB, peer, 4, 0x31).unwrap();
        w.run(4, 1);
        let (n, _, port) = w.plane.recv(&mut w.set, &mut w.io, 0xAA, lane, 4096, 0x40).unwrap();
        assert_eq!((n, port), (4, 6000));
    }

    /// A frame that refuses the bytes leaves them in the stream.
    #[test]
    fn a_refused_frame_loses_no_stream_bytes() {
        let mut w = World::new();
        let door = w.plane.stream_listen(&mut w.set, 0xBB, 80).unwrap();
        let client = w.dial(0xAA, HOME, 80, 5000).unwrap();
        w.run(6, 1);
        let (lane, _) = w.plane.stream_accept(&mut w.set, 0xBB, door).unwrap();
        w.send(0xAA, client, b"KEEP");
        w.run(6, 1);
        w.io.fails = true;
        assert_eq!(w.recv(0xBB, lane).unwrap_err(), E_REFUSED);
        w.io.fails = false;
        assert_eq!(w.recv(0xBB, lane).unwrap(), b"KEEP");
        assert_eq!(w.recv(0xBB, lane).unwrap_err(), E_EMPTY);
    }

    fn manager_word(w: &mut World, badge: u64, op: u64, a0: u64, a1: u64) -> u64 {
        let mut handler = SocketsHandler {
            plane: &mut w.plane,
            set: &mut w.set,
            io: &mut w.io,
            cx: w.iface.context(),
        };
        let void = nomad::wire::VOID_CAP;
        match handler.request(badge, [op, 7, a0, a1], [void; 4]) {
            nomad::server::Reply::Sync { data, .. } => Reply::decode(&data).status,
            other => panic!("{other:?}"),
        }
    }

    /// v6: a lane given to a child serves both; the parent's close does
    /// not end it; the last holder's close sends the FIN.
    #[test]
    fn a_given_lane_lives_until_its_last_holder_closes() {
        let (parent, child) = (net_app_badge(10), net_app_badge(11));
        let mut w = World::new();
        let door = w.plane.stream_listen(&mut w.set, 0xBB, 80).unwrap();
        let lane = w.dial(parent, HOME, 80, 5000).unwrap();
        w.run(6, 1);
        let (peer, _) = w.plane.stream_accept(&mut w.set, 0xBB, door).unwrap();
        assert_eq!(manager_word(&mut w, NET_MANAGER_BRAND, NS_OP_GIVE, lane, 10 | 11 << 32), NS_OK);
        assert_eq!(w.send(child, lane, b"KID"), 3);
        w.plane.close(&mut w.set, parent, lane).unwrap();
        assert_eq!(w.plane.stream_state(&mut w.set, parent, lane).unwrap_err(), E_BAD_HANDLE);
        w.run(6, 1);
        assert_eq!(w.recv(0xBB, peer).unwrap(), b"KID");
        assert_eq!(w.recv(0xBB, peer).unwrap_err(), E_EMPTY, "no FIN while the child holds it");
        w.plane.close(&mut w.set, child, lane).unwrap();
        w.run(6, 1);
        assert_eq!(w.recv(0xBB, peer).unwrap(), b"", "the last close is the FIN");
    }

    /// v6: data landing on a shared lane wakes every holder that waits
    /// (a forked child blocked in recv, and its parent).
    #[test]
    fn data_on_a_shared_lane_wakes_every_holder() {
        let (parent, child) = (net_app_badge(30), net_app_badge(31));
        let mut w = World::new();
        let door = w.plane.stream_listen(&mut w.set, 0xBB, 80).unwrap();
        let lane = w.dial(parent, HOME, 80, 5000).unwrap();
        w.run(6, 1);
        let (peer, _) = w.plane.stream_accept(&mut w.set, 0xBB, door).unwrap();
        assert_eq!(manager_word(&mut w, NET_MANAGER_BRAND, NS_OP_CLONE, 30, 31), NS_OK);
        assert_eq!(w.plane.set_wake(&mut w.set, parent, 0x71), None);
        assert_eq!(w.plane.set_wake(&mut w.set, child, 0x72), None);
        w.run(3, 1);
        w.plane.ring(&w.set, &mut w.io, true);
        w.io.woken.clear();
        assert_eq!(w.send(0xBB, peer, b"DATA"), 4);
        w.plane.settle(&w.set);
        w.run(6, 1);
        w.plane.ring(&w.set, &mut w.io, true);
        assert!(w.io.woken.contains(&0x71) && w.io.woken.contains(&0x72), "{:?}", w.io.woken);
        assert_eq!(w.recv(child, lane).unwrap(), b"DATA");
    }

    /// v6: an app's session ending leaves its sockets (an execve'd image
    /// reconnects); the manager's DROP ends them; others end at once.
    #[test]
    fn an_app_socket_outlives_its_session_until_drop() {
        let app = net_app_badge(12);
        let mut w = World::new();
        let door = w.plane.stream_listen(&mut w.set, app, 80).unwrap();
        let mut handler = SocketsHandler {
            plane: &mut w.plane,
            set: &mut w.set,
            io: &mut w.io,
            cx: w.iface.context(),
        };
        handler.disconnected(app);
        handler.disconnected(0xAA);
        assert!(w.plane.stream_state(&mut w.set, app, door).is_ok());
        assert_eq!(manager_word(&mut w, NET_MANAGER_BRAND, NS_OP_DROP, 12, 0), NS_OK);
        assert_eq!(w.plane.stream_state(&mut w.set, app, door).unwrap_err(), E_BAD_HANDLE);
        assert!(w.plane.entries.iter().flatten().next().is_none());
    }

    /// v6: CLONE copies every holding (fork); KEEP keeps the marked ones
    /// (execve); only the manager's badge is heard; a stranger's handle
    /// cannot be given.
    #[test]
    fn clone_keep_and_the_manager_wall() {
        let (a, b) = (net_app_badge(20), net_app_badge(21));
        let mut w = World::new();
        let one = w.plane.stream_listen(&mut w.set, a, 80).unwrap();
        let two = w.plane.stream_listen(&mut w.set, a, 81).unwrap();
        let other = w.plane.stream_listen(&mut w.set, 0xCC, 82).unwrap();
        assert_eq!(manager_word(&mut w, a, NS_OP_CLONE, 20, 21), E_REFUSED, "an app is not the manager");
        assert_eq!(manager_word(&mut w, NET_MANAGER_BRAND, NS_OP_GIVE, other, 20 | 21 << 32), E_BAD_HANDLE);
        assert_eq!(manager_word(&mut w, NET_MANAGER_BRAND, NS_OP_CLONE, 20, 20), E_BAD_ARGS);
        assert_eq!(manager_word(&mut w, NET_MANAGER_BRAND, NS_OP_CLONE, 20, 21), NS_OK);
        assert!(w.plane.stream_state(&mut w.set, b, one).is_ok());
        assert!(w.plane.stream_state(&mut w.set, b, two).is_ok());
        assert!(w.plane.stream_state(&mut w.set, b, other).is_err());
        assert_eq!(manager_word(&mut w, NET_MANAGER_BRAND, NS_OP_KEEP, 21, other), E_BAD_HANDLE);
        assert_eq!(manager_word(&mut w, NET_MANAGER_BRAND, NS_OP_KEEP, 21, two), NS_OK);
        assert_eq!(manager_word(&mut w, NET_MANAGER_BRAND, NS_OP_KEEP, 21, 0), NS_OK);
        assert!(w.plane.stream_state(&mut w.set, b, one).is_err());
        assert!(w.plane.stream_state(&mut w.set, b, two).is_ok());
        assert!(w.plane.stream_state(&mut w.set, a, one).is_ok(), "a still holds it");
    }

    /// Every conveyed cap is released, whatever the opcode asks for.
    #[test]
    fn every_conveyed_cap_is_released() {
        let mut w = World::new();
        let mut handler = SocketsHandler {
            plane: &mut w.plane,
            set: &mut w.set,
            io: &mut w.io,
            cx: w.iface.context(),
        };
        let void = nomad::wire::VOID_CAP;
        handler.request(0xAA, [99, 1, 0, 0], [0x51, 0x52, 0x53, 0x54]);
        handler.request(0xAA, Request::iface_info(1).data(), [void, 0x55, void, void]);
        handler.notify(0xAA, [0; 4], [0x56, void, void, void]);
        assert_eq!(w.io.released, [0x51, 0x52, 0x53, 0x54, 0x55, 0x56]);
    }

    /// The echo gives back more than its buffers hold, ends with the
    /// peer, and serves the next one.
    #[test]
    fn the_echo_loses_nothing_and_serves_again() {
        let mut w = World::new();
        let mut socket = SocketPlane::stream_socket();
        socket.listen(7).unwrap();
        let echo = w.set.add(socket);
        for round in 0..2u64 {
            let client = w.dial(0xAA, HOME, 7, 5000 + round).unwrap();
            let out: std::vec::Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
            let (mut sent, mut back) = (0, std::vec::Vec::new());
            for turn in 0..4000 {
                w.run(1, 1);
                echo_turn(w.set.get_mut::<tcp::Socket>(echo), 7);
                if sent < out.len() && w.state(0xAA, client) == STREAM_ESTABLISHED {
                    let end = out.len().min(sent + 4096);
                    sent += w.send(0xAA, client, &out[sent..end]) as usize;
                }
                // A slow reader: the echo's send buffer fills up.
                if turn > 200 {
                    if let Ok(bytes) = w.recv(0xAA, client) {
                        back.extend(bytes);
                    }
                }
            }
            assert!(back == out, "round {round}: {} of {} back", back.len(), out.len());
            w.plane.close(&mut w.set, 0xAA, client).unwrap();
            for _ in 0..50 {
                w.run(1, 5);
                echo_turn(w.set.get_mut::<tcp::Socket>(echo), 7);
            }
            assert!(w.set.get::<tcp::Socket>(echo).is_listening());
        }
    }

    /// The v4 resolver wing: no resolver refuses honestly; an armed one
    /// takes the lookup (pending on a silent wire), walls the owner,
    /// CLOSE cancels; IFACE_INFO answers the applied addressing.
    #[test]
    fn the_resolver_wing_starts_polls_and_cancels() {
        let (mut iface, _dev, mut set) = stack();
        let mut plane = SocketPlane::new();
        let mut io = FakeIo::new();
        io.put(0x30, b"example.org");
        assert_eq!(
            plane.dns_start(iface.context(), &mut set, &mut io, 0xAA, 11, 0x30).unwrap_err(),
            E_REFUSED
        );
        let h = set.add(dns_socket(&[IpAddress::v4(192, 168, 0, 254)]));
        plane.set_dns(Some(h));
        let q = plane.dns_start(iface.context(), &mut set, &mut io, 0xAA, 11, 0x30).unwrap();
        assert_eq!(plane.dns_poll(&mut set, 0xAA, q).unwrap_err(), E_EMPTY);
        assert_eq!(plane.dns_poll(&mut set, 0xBB, q).unwrap_err(), E_BAD_HANDLE);
        io.put(0x31, b"bad name!");
        assert_eq!(
            plane.dns_start(iface.context(), &mut set, &mut io, 0xAA, 9, 0x31).unwrap_err(),
            E_BAD_ARGS
        );
        plane.close(&mut set, 0xAA, q).unwrap();
        assert_eq!(plane.dns_poll(&mut set, 0xAA, q).unwrap_err(), E_BAD_HANDLE);
        // The per-client cap.
        for _ in 0..DNS_PER_CLIENT {
            plane.dns_start(iface.context(), &mut set, &mut io, 0xAA, 11, 0x30).unwrap();
        }
        assert_eq!(
            plane.dns_start(iface.context(), &mut set, &mut io, 0xAA, 11, 0x30).unwrap_err(),
            E_REFUSED
        );
        plane.dns_reset(&mut set, &[]);
        plane.net = NetState {
            address: ip_pack(10, 0, 2, 15) as u32,
            prefix: 24,
            gateway: ip_pack(10, 0, 2, 2) as u32,
            dns: [ip_pack(10, 0, 2, 3) as u32, 0, 0],
            flags: NET_STATE_CONFIGURED,
            ..NetState::default()
        };
        let (r0, r1) = plane.iface_info();
        assert_eq!((iface_ip(r0), iface_prefix(r0)), (ip_pack(10, 0, 2, 15), 24));
        assert_ne!(r0 & IFACE_DHCP, 0);
        assert_eq!(r1, ip_pack(10, 0, 2, 2) | (ip_pack(10, 0, 2, 3) << 32));
    }

    /// v7: everybody may look, the configurator's door alone changes, and
    /// that door does nothing else.
    #[test]
    fn only_a_configurator_sets_the_interface_up() {
        let mut w = World::new();
        let mut ask = |badge: u64, op: u64, len: u64, frame: &[u8], file: bool| {
            w.io.put(0x50, frame);
            w.io.kept = file.then(std::vec::Vec::new);
            let mut handler =
                SocketsHandler { plane: &mut w.plane, set: &mut w.set, io: &mut w.io, cx: w.iface.context() };
            let cap = nomad::wire::VOID_CAP;
            let nomad::server::Reply::Sync { data, .. } = handler.request(badge, [op, 7, len, 0], [0x50, cap, cap, cap])
            else {
                panic!("the plane answers at once");
            };
            let page = w.io.frames[&0x50].clone();
            (Reply::decode(&data), page, w.io.kept.clone(), w.plane.wanted.take())
        };
        let (app, tool) = (net_app_badge(12), net_config_badge(12));
        let config = NetConfig {
            manual: true,
            address: ip_pack(10, 0, 2, 15) as u32,
            prefix: 24,
            gateway: ip_pack(10, 0, 2, 2) as u32,
            dns: [ip_pack(10, 0, 2, 3) as u32, 0, 0],
        };
        let bytes = config.encode();
        let len = bytes.len() as u64;
        for badge in [app, NET_MANAGER_BRAND, NET_SERVICE_BRAND] {
            let (reply, _, _, wanted) = ask(badge, NS_OP_CONFIG_SET, len, &bytes, true);
            assert_eq!((reply.status, wanted), (E_DENIED, None));
        }
        let (reply, _, kept, wanted) = ask(tool, NS_OP_CONFIG_SET, len, &bytes, true);
        assert_eq!((reply.status, reply.r0, wanted), (NS_OK, 1, Some(config)));
        assert_eq!(kept.as_deref(), Some(&bytes[..]));
        let page = [0; NET_STATE_BYTES + 8];
        let (reply, page, ..) = ask(app, NS_OP_CONFIG_GET, page.len() as u64, &page, true);
        let state = NetState::decode(&page).unwrap();
        assert_eq!((reply.status, state.config, state.flags), (NS_OK, config, NET_STATE_KEPT));
        // Nowhere to keep it: it holds until the next start, and says so.
        let (reply, _, _, wanted) = ask(tool, NS_OP_CONFIG_SET, len, &NetConfig::default().encode(), false);
        assert_eq!((reply.status, reply.r0, wanted), (NS_OK, 0, Some(NetConfig::default())));
        // What is no configuration changes nothing.
        for (len, frame) in [(len, &[0; 32][..]), (31, &bytes[..]), (len, &bytes[..8]), (1 << 40, &bytes[..])] {
            let (reply, _, _, wanted) = ask(tool, NS_OP_CONFIG_SET, len, frame, true);
            assert!(reply.status != NS_OK && wanted.is_none());
        }
        assert_eq!(ask(app, NS_OP_CONFIG_GET, 71, &[0; 71], true).0.status, E_TOO_SMALL);
        for op in [NS_OP_DIAL, NS_OP_STREAM_LISTEN, NS_OP_DNS_START, NS_OP_DROP, NS_OP_SET_WAKE] {
            assert_eq!(ask(tool, op, 1, &[0; 8], true).0.status, E_DENIED, "op {op}");
        }
    }
}
