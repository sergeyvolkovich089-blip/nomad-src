//! NSOCK — the datagram-socket protocol of the network server
//! (srv-net), the socket plane frozen over the session model
//! (AUTH-REMOTE-DESIGN.md §1; the v1 drop — "net: CALL dropped
//! (sockets unfrozen)" — is gone).
//!
//! A request is one CALL on srv-net's doorbell through the standard
//! session model (`ClientSession` → conversation ring → `ServerLoop`):
//! the invocation ABI's four data slots and four capability slots
//! carry everything. The datagram payload rides a **conveyed frame**
//! (the GIO zero-copy discipline: the caller's frame cap rides the
//! train, the server copies the datagram straight out of / into the
//! caller's memory, all-or-nothing, never fragmenting).
//!
//! ## Message layout (the invocation convention: 4 data + 4 cap slots)
//!
//! ```text
//! DIAL:     request data = [opcode, tag, dst_ip, dst_port|src_port<<32]  caps = [-, -, -, -]
//!           reply        = [tag, status, handle, -]
//! SEND:     request data = [opcode, tag, handle, len]                   caps = [frame, -, -, -]
//!           reply        = [tag, status, -, -]
//! RECV:     request data = [opcode, tag, handle, buf_len]             caps = [frame, -, -, -]
//!           reply        = [tag, status, len, src_ip]                      // src_port в data[3]>>32
//! CLOSE:    request data = [opcode, tag, handle, -]                       caps = [-, -, -, -]
//!           reply        = [tag, status, -, -]
//! POLL:     request data = [opcode, tag, handle, -]                       caps = [-, -, -, -]
//!           reply        = [tag, status, ready, -]
//! LISTEN:   request data = [opcode, tag, port, -]                          caps = [-, -, -, -]
//!           reply        = [tag, status, handle, -]
//! SEND_TO:  request data = [opcode, tag, handle, word]                    caps = [frame, -, -, -]
//!           reply        = [tag, status, -, -]
//! STREAM_DIAL (v3):     data = [opcode, tag, dst_ip, dst_port|src_port<<32] caps = [-, -, -, -]
//!           reply        = [tag, status, handle, -]        // TCP connect — ASYNC: the
//!           establishment rides the stack's own polls (STATE until 2)
//! STREAM_LISTEN (v3):    data = [opcode, tag, port, -]                  caps = [-, -, -, -]
//!           reply        = [tag, status, handle, -]
//! STREAM_ACCEPT (v3):   data = [opcode, tag, handle, -]                  caps = [-, -, -, -]
//!           reply        = [tag, status, handle, src_ip|src_port<<32] // E_EMPTY until a
//!           connection lands; the listener keeps listening (a fresh
//!           listener replaces it under the same port)
//! STREAM_SEND (v3):     data = [opcode, tag, handle, len]                 caps = [frame, -, -, -]
//!           reply        = [tag, status, taken, -]         // PARTIAL — a stream, not a
//!           datagram: the count is whatever the socket's buffer took (0 = full)
//! STREAM_RECV (v3):     data = [opcode, tag, handle, buf_len]              caps = [frame, -, -, -]
//!           reply        = [tag, status, len, -]           // E_EMPTY when nothing landed
//! STREAM_STATE (v3):    data = [opcode, tag, handle, -]                  caps = [-, -, -, -]
//!           reply        = [tag, status, state, ready]      // state: 1 connecting, 2
//!           established, 3 closed; ready: bit0 readable, bit1 writable
//! ```
//!
//! v2 adds the listen wing (v1's words keep their numbers — the
//! frozen-ABI rule: only append). [`NS_OP_LISTEN`] binds a port with
//! no aimed destination (a server's own door); [`NS_OP_SEND_TO`]
//! answers an arbitrary origin — the source word a RECV reply
//! carried (`src_ip | src_port<<32`, packed with the length into
//! the one argument word the four-slot convention leaves: the low
//! 16 bits the length, the high 48 the origin). SEND demands an
//! aimed (dialed) lane, SEND_TO a listen lane — the mix refuses.
//!
//! The tag is the caller's correlation id, echoed unchanged. `handle`
//! is the server's socket id (0 = none; ids are not reused within a
//! server's life). `dst_ip`/`src_ip` are the four octets packed in
//! the word, little-endian by octet (`10.1.2.3` = `0x0302_010A`).
//!
//! ## The datagram discipline is all-or-nothing
//!
//! `SEND` transmits the first `len` bytes of the caller's frame;
//! `RECV` writes the next datagram into the caller's frame — the
//! frame must cover the whole datagram ([`E_TOO_SMALL`] otherwise —
//! like GIO and NIC, transfers never fragment). The reply carries
//! the sender's address so a server-side reply can be aimed back
//! (AUTHR/KDC both answer to the origin).
//!
//! ## No park discipline on this plane in v1
//!
//! The server drains its doorbell non-blockingly between stack polls
//! (`ServerLoop::poll_once`): a CALL is answered the same poll turn it
//! arrives in — the reply ride is the session's ring, so the caller
//! parks in its own `LQ_BLOCK`-shaped wait exactly as with any other
//! server. `POLL` is the caller's cheap readiness probe; the honest
//! answer to a not-ready `RECV` is a status, not a park.
//!
//! ## Status codes are the protocol's stable contract
//!
//! They ride in the reply (`status = 0` on success), not in `r0`:
//! the invocation itself succeeded. The values are part of the ABI —
//! never renumber (the same rule the kernel subsystem codes follow).

#![no_std]

/// The protocol version this crate speaks (bumped on incompatible
/// changes; a server refusing an unknown opcode replies
/// [`E_BAD_OPCODE`] — never a silent drop). v2: the listen wing
/// ([`NS_OP_LISTEN`], [`NS_OP_SEND_TO`]) — the v1 words keep their
/// numbers, the version word tells the peers apart. v3: the STREAM
/// wing (TCP, ops 8..13 — smoltcp's own sockets); the frozen words
/// keep their numbers, the stream words land at the table's end.
/// v4: the resolver + interface wing (ops 14..16 — DNS_START,
/// DNS_POLL, IFACE_INFO; the stack's DHCPv4 lease or static facts
/// answer them). v5: [`NS_OP_SET_WAKE`]. v6: sockets with several
/// holders — the process manager's GIVE/CLONE/KEEP/DROP (ops 18..21).
/// v7: the interface's configuration, CONFIG_GET and CONFIG_SET.
pub const VERSION: u64 = 7;

// ---------------------------------------------------------------------------
// Opcodes
// ---------------------------------------------------------------------------

/// `DIAL` — bind `src_port`, aim at `dst_ip:dst_port`, answer a
/// `handle`. The server's socket table is bounded; a full table
/// answers [`E_REFUSED`] (the caller may CLOSE and retry).
pub const NS_OP_DIAL: u64 = 1;
/// `SEND` — transmit `len` bytes of the conveyed frame through
/// `handle`.
pub const NS_OP_SEND: u64 = 2;
/// `RECV` — take the next datagram into the conveyed frame; the
/// reply carries `len` and the sender's address.
pub const NS_OP_RECV: u64 = 3;
/// `CLOSE` — release `handle` (and its binding).
pub const NS_OP_CLOSE: u64 = 4;
/// `POLL` — readiness: is there a datagram waiting on `handle`?
pub const NS_OP_POLL: u64 = 5;
/// `LISTEN` (v2) — bind `port` with no aimed destination (a server's
/// own door): RECV answers whoever sent, SEND_TO aims the reply.
pub const NS_OP_LISTEN: u64 = 6;
/// `SEND_TO` (v2) — transmit `len` bytes of the conveyed frame
/// through a listen `handle` aimed at the origin word a RECV reply
/// carried (the server's reply lane — the aimed lane's SEND sibling).
pub const NS_OP_SEND_TO: u64 = 7;
/// `STREAM_DIAL` (v3) — open a TCP lane: bind `src_port`, aim at
/// `dst_ip:dst_port`, answer a handle. The connect is **asynchronous**
/// (the stack's own polls drive the handshake — STATE answers 1 until
/// it lands); a refused handshake turns the state CLOSED.
pub const NS_OP_STREAM_DIAL: u64 = 8;
/// `STREAM_LISTEN` (v3) — bind `port` as a TCP door: ACCEPT answers a
/// handle per landed connection (a fresh listener re-arms under the
/// same port — smoltcp's one-connection-per-listener discipline).
pub const NS_OP_STREAM_LISTEN: u64 = 9;
/// `STREAM_ACCEPT` (v3) — take the next landed connection off a listen
/// handle: the answer is the ACCEPTED stream's own handle (the reply's
/// r1 packs the peer's address), or [`E_EMPTY`] when none landed yet.
pub const NS_OP_STREAM_ACCEPT: u64 = 10;
/// `STREAM_SEND` (v3) — copy `len` bytes of the conveyed frame into
/// the stream's send buffer — the answer is the count TAKEN (a stream,
/// not a datagram: partial sends are legal, `0` = the buffer is full,
/// the caller's own retry word).
pub const NS_OP_STREAM_SEND: u64 = 11;
/// `STREAM_RECV` (v3) — take up to `buf_len` bytes out of the stream
/// into the conveyed frame — the answer is the count (0 is never a
/// lie: nothing landed answers [`E_EMPTY`], a closed stream answers
/// the plain 0 once the buffer drains).
pub const NS_OP_STREAM_RECV: u64 = 12;
/// `STREAM_STATE` (v3) — the lane's own word: `r0` the state, `r1` the
/// readiness bits (the poll probe's sibling for a stream).
pub const NS_OP_STREAM_STATE: u64 = 13;
/// `DNS_START` (v4) — start an A-record lookup: the conveyed frame holds
/// the name's `len` bytes (ASCII, ≤ [`MAX_DNS_NAME`]); the answer is a
/// query handle (the CLOSE word cancels it). The query rides the
/// stack's resolver (the DHCP lease's servers, or none — E_REFUSED).
pub const NS_OP_DNS_START: u64 = 14;
/// `DNS_POLL` (v4) — the query's progress: [`E_EMPTY`] while pending;
/// on success `r0` = the address count (≥ 1), `r1` = the first IPv4
/// (packed) — the handle is spent; a failed lookup answers
/// [`E_NOT_FOUND`] (the handle is spent too).
pub const NS_OP_DNS_POLL: u64 = 15;
/// `IFACE_INFO` (v4) — the interface's addressing: `r0` = ip (packed,
/// low 32) | prefix << 32 | [`IFACE_CONFIGURED`] / [`IFACE_DHCP`] flag
/// bits; `r1` = gateway (low 32) | first DNS server << 32.
pub const NS_OP_IFACE_INFO: u64 = 16;
/// `SET_WAKE` (v5) — `caps[0]` is a send-only channel reference, the
/// client's wake lane. After a pass of the stack that changed one of
/// the client's sockets or lookups (data, room, a connection landed or
/// closed, an answer), srv-net sends it a word: "look again". It sends
/// without waiting: a full lane already holds a wake, a closed one is
/// dropped. Changes the client's own requests make do not ring. One
/// lane per client; a second replaces the first. An older server
/// answers [`E_BAD_OPCODE`], and the client keeps polling.
pub const NS_OP_SET_WAKE: u64 = 17;
/// `GIVE` (v6, the manager's door only — [`NET_MANAGER_BRAND`]): the
/// socket `a0` that app `a1 & 0xFFFF_FFFF` holds gains the holder app
/// `a1 >> 32` under the same handle (a launched child). Apps are named
/// by pid ([`net_app_badge`]). The source must hold it
/// ([`E_BAD_HANDLE`]); the target must have room ([`E_REFUSED`]).
pub const NS_OP_GIVE: u64 = 18;
/// `CLONE` (v6, manager only): every socket app `a0` holds gains app
/// `a1` (a forked child). All or nothing: no room → [`E_REFUSED`].
pub const NS_OP_CLONE: u64 = 19;
/// `KEEP` (v6, manager only): app `a0` replaces its image (`execve`).
/// `a1` ≠ 0 marks that handle to survive; `a1` = 0 commits: the app
/// stops holding every socket not marked.
pub const NS_OP_KEEP: u64 = 20;
/// `DROP` (v6, manager only): app `a0` is gone — it stops holding
/// everything; a socket nobody holds closes. An app's sockets end only
/// by its own CLOSE, KEEP or DROP: its session ending (an `execve`, a
/// child that never connected) does not touch them.
pub const NS_OP_DROP: u64 = 21;
/// `CONFIG_GET` (v7): the conveyed frame (`a0` = its capacity, at least
/// [`NET_STATE_BYTES`]) gets a [`NetState`]: what was asked for and what the
/// interface has now.
pub const NS_OP_CONFIG_GET: u64 = 22;
/// `CONFIG_SET` (v7, a configurator's badge only — [`net_config_badge`]):
/// the conveyed frame's first `a0` = [`NET_CONFIG_BYTES`] bytes are the new
/// [`NetConfig`]. It holds from the reply on; `r0` = 1 when the next start
/// will have it too, 0 when it could not be kept (no root volume, an image
/// in memory of another system).
pub const NS_OP_CONFIG_SET: u64 = 23;

// ---------------------------------------------------------------------------
// Status codes
// ---------------------------------------------------------------------------

/// Success.
pub const NS_OK: u64 = 0;
/// The opcode is not part of this version.
pub const E_BAD_OPCODE: u64 = 1;
/// `handle` names no socket of the caller's (sockets are per-badge:
/// a handle is only ever answered to the badge that dialed it).
pub const E_BAD_HANDLE: u64 = 2;
/// The frame does not cover the datagram (all-or-nothing).
pub const E_TOO_SMALL: u64 = 3;
/// Nothing to receive yet (`RECV`), or nothing to send yet (the
/// route's neighbour is unresolved).
pub const E_EMPTY: u64 = 4;
/// The socket table is full / the server refuses a new dial.
pub const E_REFUSED: u64 = 5;
/// The datagram is larger than the plane's fixed ceiling.
pub const E_TOO_LARGE: u64 = 6;
/// The argument words are inconsistent (a zero port, a zero frame
/// cap where one is required).
pub const E_BAD_ARGS: u64 = 7;
/// The stream lane is CLOSED (a dial that never established, a peer's
/// FIN, a refused handshake) — the honest word for SEND/RECV on a dead
/// lane (v3's own row; E_EMPTY stays the "nothing yet" word).
pub const E_CLOSED: u64 = 8;
/// The stream op named a datagram lane (or a datagram op named a
/// stream lane) — the mix refuses (v3's own wall).
pub const E_NOT_STREAM: u64 = 9;
/// The name lookup failed (no such name, every server timed out) —
/// v4's resolver row.
pub const E_NOT_FOUND: u64 = 10;
/// The local port is held by another lane or door (DIAL, LISTEN,
/// STREAM_LISTEN), or the same TCP connection already exists
/// (STREAM_DIAL) — pick another port.
pub const E_IN_USE: u64 = 11;

/// The badge may not do this (v7: CONFIG_SET off an ordinary `net` door).
pub const E_DENIED: u64 = 12;

/// The resolver's name ceiling (the DNS wire's own 255 octets).
pub const MAX_DNS_NAME: u64 = 255;

/// `IFACE_INFO` r0 flag: the interface has an address (static facts or
/// a live DHCP lease).
pub const IFACE_CONFIGURED: u64 = 1 << 40;
/// `IFACE_INFO` r0 flag: the address came from DHCPv4.
pub const IFACE_DHCP: u64 = 1 << 41;

/// Packs `IFACE_INFO`'s `r0` (ip | prefix<<32 | flags).
pub const fn iface_word(ip: u64, prefix: u64, flags: u64) -> u64 {
    (ip & 0xFFFF_FFFF) | ((prefix & 0xFF) << 32) | flags
}
/// `IFACE_INFO` r0's ip half.
pub const fn iface_ip(r0: u64) -> u64 {
    r0 & 0xFFFF_FFFF
}
/// `IFACE_INFO` r0's prefix length.
pub const fn iface_prefix(r0: u64) -> u64 {
    (r0 >> 32) & 0xFF
}

/// The plane's datagram ceiling (the IPv4 path MTU the stack owns —
/// 1500 minus the IP/UDP headers; SEND answers [`E_TOO_LARGE`]
/// above it, so callers size frames once).
pub const MAX_DGRAM: u64 = 1472;

/// The stream frame's ceiling (one page — the send/recv transfer
/// unit; the v3 plane copies through one scratch page, so the frame
/// rides one page whole).
pub const MAX_STREAM: u64 = 4096;

// -- the stream states (v3) -------------------------------------------------

/// `STREAM_STATE`'s answer: the handshake is in flight (SYN-SENT /
/// SYN-RECEIVED — the stack's own polls complete it).
pub const STREAM_CONNECTING: u64 = 1;
/// The lane is established (the connect/accept's success word).
pub const STREAM_ESTABLISHED: u64 = 2;
/// The lane is closed (a FIN either way, a refused handshake, a
/// reset — the send/recv words answer [`E_CLOSED`]).
pub const STREAM_CLOSED: u64 = 3;
/// `STREAM_STATE`'s readiness bit0: a RECV would answer bytes.
pub const STREAM_READABLE: u64 = 1;
/// `STREAM_STATE`'s readiness bit1: a SEND would take bytes.
pub const STREAM_WRITABLE: u64 = 2;

/// The "no handle" word (DIAL's failure reply keeps it).
pub const NO_HANDLE: u64 = 0;

// ---------------------------------------------------------------------------
// Address packing
// ---------------------------------------------------------------------------

/// Packs the four octets of an IPv4 address into one word,
/// little-endian by octet (`10.1.2.3` = `0x0302_010A`).
pub const fn ip_pack(o0: u8, o1: u8, o2: u8, o3: u8) -> u64 {
    o0 as u64 | (o1 as u64) << 8 | (o2 as u64) << 16 | (o3 as u64) << 24
}

/// Unpacks a packed IPv4 word into its four octets.
pub const fn ip_unpack(word: u64) -> (u8, u8, u8, u8) {
    (
        (word & 0xFF) as u8,
        ((word >> 8) & 0xFF) as u8,
        ((word >> 16) & 0xFF) as u8,
        ((word >> 24) & 0xFF) as u8,
    )
}

// ---------------------------------------------------------------------------
// The interface's configuration (v7)
// ---------------------------------------------------------------------------

/// DNS servers a configuration names at most.
pub const NET_DNS_MAX: usize = 3;
/// The size of an encoded [`NetConfig`].
pub const NET_CONFIG_BYTES: usize = 32;
/// The size of an encoded [`NetState`].
pub const NET_STATE_BYTES: usize = 72;
const NET_CONFIG_MAGIC: [u8; 3] = *b"NC1";
const MODE_AUTO: u8 = 1;
const MODE_MANUAL: u8 = 2;

/// What the interface is asked to be. Addresses are packed ([`ip_pack`]),
/// 0 is none. srv-net keeps the same bytes in its file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetConfig {
    /// The address, prefix and gateway are the user's; otherwise the
    /// network's own (DHCPv4), and those three are 0.
    pub manual: bool,
    pub address: u32,
    pub prefix: u8,
    pub gateway: u32,
    /// The servers to ask for names. In the automatic mode they replace the
    /// network's; without any the network's own are asked.
    pub dns: [u32; NET_DNS_MAX],
}

/// What is wrong with a configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadConfig {
    Address,
    Prefix,
    Gateway,
    Dns,
}

/// An address a host can have or be reached by: not this network (0), the
/// machine itself (127), multicast or reserved (224 and up).
const fn is_host(packed: u32) -> bool {
    let first = packed & 0xFF;
    first != 0 && first != 127 && first < 224
}

impl NetConfig {
    /// Whether the interface can be set up so.
    pub fn check(&self) -> Result<(), BadConfig> {
        if self.manual {
            if !is_host(self.address) {
                return Err(BadConfig::Address);
            }
            if self.prefix == 0 || self.prefix > 32 {
                return Err(BadConfig::Prefix);
            }
            // In the order of the wire, so that a prefix is a mask of the top.
            let (own, gate) = (self.address.swap_bytes(), self.gateway.swap_bytes());
            let hosts = if self.prefix == 32 { 0 } else { u32::MAX >> self.prefix };
            // The network's own number and its broadcast are nobody's; a /31
            // is a link of two and has neither.
            if self.prefix < 31 && (own & hosts == 0 || own & hosts == hosts) {
                return Err(BadConfig::Address);
            }
            if self.gateway != 0 && (!is_host(self.gateway) || gate == own || gate & !hosts != own & !hosts) {
                return Err(BadConfig::Gateway);
            }
        } else if self.address != 0 || self.prefix != 0 {
            return Err(BadConfig::Address);
        } else if self.gateway != 0 {
            return Err(BadConfig::Gateway);
        }
        // No gaps: the first is asked first.
        let given = self.dns.iter().take_while(|d| **d != 0).count();
        if self.dns[given..].iter().any(|d| *d != 0) || self.dns[..given].iter().any(|d| !is_host(*d)) {
            return Err(BadConfig::Dns);
        }
        Ok(())
    }

    pub fn encode(&self) -> [u8; NET_CONFIG_BYTES] {
        let mut out = [0; NET_CONFIG_BYTES];
        out[..3].copy_from_slice(&NET_CONFIG_MAGIC);
        out[3] = if self.manual { MODE_MANUAL } else { MODE_AUTO };
        let words = [self.address, self.prefix as u32, self.gateway, self.dns[0], self.dns[1], self.dns[2]];
        put_words(&mut out[4..], &words);
        out
    }

    /// A configuration that is one and passes [`Self::check`].
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.get(..NET_CONFIG_BYTES)?;
        if bytes[..3] != NET_CONFIG_MAGIC || !matches!(bytes[3], MODE_AUTO | MODE_MANUAL) {
            return None;
        }
        let word = |i: usize| word_at(bytes, 4 + i * 4);
        if word(6) != 0 {
            return None;
        }
        let config = NetConfig {
            manual: bytes[3] == MODE_MANUAL,
            address: word(0),
            prefix: u8::try_from(word(1)).ok()?,
            gateway: word(2),
            dns: [word(3), word(4), word(5)],
        };
        config.check().ok().map(|()| config)
    }
}

fn word_at(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(word)
}

fn put_words(out: &mut [u8], words: &[u32]) {
    for (place, word) in out.chunks_exact_mut(4).zip(words) {
        place.copy_from_slice(&word.to_le_bytes());
    }
}

/// [`NetState`]'s flag: the interface has an address.
pub const NET_STATE_CONFIGURED: u32 = 1;
/// [`NetState`]'s flag: the configuration is kept for the next start.
pub const NET_STATE_KEPT: u32 = 2;

/// `CONFIG_GET`'s answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetState {
    pub config: NetConfig,
    pub flags: u32,
    pub mac: [u8; 6],
    /// What the interface has now (0: nothing yet).
    pub address: u32,
    pub prefix: u8,
    pub gateway: u32,
    pub dns: [u32; NET_DNS_MAX],
}

impl NetState {
    pub fn encode(&self) -> [u8; NET_STATE_BYTES] {
        let mut out = [0; NET_STATE_BYTES];
        out[..NET_CONFIG_BYTES].copy_from_slice(&self.config.encode());
        put_words(&mut out[32..36], &[self.flags]);
        out[36..42].copy_from_slice(&self.mac);
        let now = [self.address, self.prefix as u32, self.gateway, self.dns[0], self.dns[1], self.dns[2]];
        put_words(&mut out[44..], &now);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.get(..NET_STATE_BYTES)?;
        let mut mac = [0; 6];
        mac.copy_from_slice(&bytes[36..42]);
        let word = |i: usize| word_at(bytes, 44 + i * 4);
        Some(NetState {
            config: NetConfig::decode(bytes)?,
            flags: word_at(bytes, 32),
            mac,
            address: word(0),
            prefix: u8::try_from(word(1)).ok()?,
            gateway: word(2),
            dns: [word(3), word(4), word(5)],
        })
    }
}

// ---------------------------------------------------------------------------
// Request / reply shaping (the four data slots)
// ---------------------------------------------------------------------------

/// One shaped request: the opcode and its three argument words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// The opcode (one of [`NS_OP_DIAL`]..[`NS_OP_POLL`]).
    pub op: u64,
    /// The caller's correlation id, echoed unchanged.
    pub tag: u64,
    /// Op-specific: DIAL — `dst_ip`; SEND/RECV/CLOSE/POLL — `handle`.
    pub a0: u64,
    /// Op-specific: DIAL — `dst_port | src_port << 32`; SEND — `len`;
    /// RECV — the caller's frame capacity `buf_len` (the geometry
    /// honesty rule: the wire carries the size — nomad's CAP_INFO
    /// exposes no frame geometry, so the caller's range is sized to
    /// the buffer and the server maps exactly that many pages).
    pub a1: u64,
}

impl Request {
    /// Shapes a `DIAL`.
    pub fn dial(tag: u64, dst_ip: u64, dst_port: u64, src_port: u64) -> Self {
        Self { op: NS_OP_DIAL, tag, a0: dst_ip, a1: dst_port | (src_port << 32) }
    }

    /// Shapes a `SEND` of `len` bytes through `handle`.
    pub fn send(tag: u64, handle: u64, len: u64) -> Self {
        Self { op: NS_OP_SEND, tag, a0: handle, a1: len }
    }

    /// Shapes a `RECV` of up to `buf_len` bytes through `handle`.
    pub fn recv(tag: u64, handle: u64, buf_len: u64) -> Self {
        Self { op: NS_OP_RECV, tag, a0: handle, a1: buf_len }
    }

    /// Shapes a `CLOSE` of `handle`.
    pub fn close(tag: u64, handle: u64) -> Self {
        Self { op: NS_OP_CLOSE, tag, a0: handle, a1: 0 }
    }

    /// Shapes a `POLL` of `handle`.
    pub fn poll(tag: u64, handle: u64) -> Self {
        Self { op: NS_OP_POLL, tag, a0: handle, a1: 0 }
    }

    /// Shapes a `LISTEN` (v2): bind `port`, no aimed destination —
    /// a server's own door (the reply lane's `SEND_TO` completes it).
    pub fn listen(tag: u64, port: u64) -> Self {
        Self { op: NS_OP_LISTEN, tag, a0: port, a1: 0 }
    }

    /// Shapes a `SEND_TO` (v2): `len` bytes of the conveyed frame out
    /// through a listen `handle`, aimed at `src` — the origin word a
    /// RECV reply carried (the packed send-to word).
    pub fn send_to(tag: u64, handle: u64, len: u64, src: u64) -> Self {
        Self { op: NS_OP_SEND_TO, tag, a0: handle, a1: send_to_word(len, src) }
    }

    /// Shapes a `STREAM_DIAL` (v3): bind `src_port`, aim at
    /// `dst_ip:dst_port` — the TCP lane's open word (the handshake
    /// completes asynchronously; `STREAM_STATE` answers it).
    pub fn stream_dial(tag: u64, dst_ip: u64, dst_port: u64, src_port: u64) -> Self {
        Self { op: NS_OP_STREAM_DIAL, tag, a0: dst_ip, a1: dst_port | (src_port << 32) }
    }

    /// Shapes a `STREAM_LISTEN` (v3): bind `port` as a TCP door.
    pub fn stream_listen(tag: u64, port: u64) -> Self {
        Self { op: NS_OP_STREAM_LISTEN, tag, a0: port, a1: 0 }
    }

    /// Shapes a `STREAM_ACCEPT` (v3) on a listen `handle`.
    pub fn stream_accept(tag: u64, handle: u64) -> Self {
        Self { op: NS_OP_STREAM_ACCEPT, tag, a0: handle, a1: 0 }
    }

    /// Shapes a `STREAM_SEND` (v3): `len` bytes of the conveyed frame
    /// into `handle`'s send buffer (the partial-take word).
    pub fn stream_send(tag: u64, handle: u64, len: u64) -> Self {
        Self { op: NS_OP_STREAM_SEND, tag, a0: handle, a1: len }
    }

    /// Shapes a `STREAM_RECV` (v3): up to `buf_len` bytes out of
    /// `handle` into the conveyed frame.
    pub fn stream_recv(tag: u64, handle: u64, buf_len: u64) -> Self {
        Self { op: NS_OP_STREAM_RECV, tag, a0: handle, a1: buf_len }
    }

    /// Shapes a `STREAM_STATE` (v3): the lane's own word.
    pub fn stream_state(tag: u64, handle: u64) -> Self {
        Self { op: NS_OP_STREAM_STATE, tag, a0: handle, a1: 0 }
    }

    /// Shapes a `DNS_START` (v4): the frame carries `name_len` bytes.
    pub fn dns_start(tag: u64, name_len: u64) -> Self {
        Self { op: NS_OP_DNS_START, tag, a0: name_len, a1: 0 }
    }

    /// Shapes a `DNS_POLL` (v4) of a query handle.
    pub fn dns_poll(tag: u64, handle: u64) -> Self {
        Self { op: NS_OP_DNS_POLL, tag, a0: handle, a1: 0 }
    }

    /// Shapes a `SET_WAKE` (v5); the lane rides `caps[0]`.
    pub fn set_wake(tag: u64) -> Self {
        Self { op: NS_OP_SET_WAKE, tag, a0: 0, a1: 0 }
    }

    /// Shapes an `IFACE_INFO` (v4).
    pub fn iface_info(tag: u64) -> Self {
        Self { op: NS_OP_IFACE_INFO, tag, a0: 0, a1: 0 }
    }

    /// The request's data slots (the invocation convention's four
    /// words: op first).
    pub const fn data(&self) -> [u64; 4] {
        [self.op, self.tag, self.a0, self.a1]
    }

    /// Decodes a request from the loop's data slots.
    pub fn decode(data: &[u64; 4]) -> Self {
        Self { op: data[0], tag: data[1], a0: data[2], a1: data[3] }
    }
}

/// One shaped reply: the tag echo, status, and two answer words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The echoed correlation id.
    pub tag: u64,
    /// The status ([`NS_OK`] or an `E_*`).
    pub status: u64,
    /// DIAL — the handle; RECV — `len`.
    pub r0: u64,
    /// RECV — `src_ip` (packed); POLL — 0/1 readiness.
    pub r1: u64,
}

impl Reply {
    /// A successful reply with the two answer words.
    pub const fn ok(tag: u64, r0: u64, r1: u64) -> Self {
        Self { tag, status: NS_OK, r0, r1 }
    }

    /// A refused reply (the answer words are zeroed).
    pub const fn err(tag: u64, status: u64) -> Self {
        Self { tag, status, r0: 0, r1: 0 }
    }

    /// The reply's data slots (the invocation convention's four
    /// words: the tag rides first, the status second — the r0 lane
    /// stays the invocation's own).
    pub const fn data(&self) -> [u64; 4] {
        [self.tag, self.status, self.r0, self.r1]
    }

    /// Decodes a reply from the loop's data slots.
    pub fn decode(data: &[u64; 4]) -> Self {
        Self { tag: data[0], status: data[1], r0: data[2], r1: data[3] }
    }
}

/// The RECV reply's sender port, packed in `r1`'s high half
/// (`src_port = data[3] >> 32`).
pub const fn recv_src_port(r1: u64) -> u64 {
    r1 >> 32
}

/// Unpacks an ACCEPT reply's peer address (the same `src_ip |
/// src_port<<32` shape a RECV reply carries — the v3 word: the
/// accepted lane's peer, for `getpeername`'s own row).
pub const fn accept_peer_ip(r1: u64) -> u64 {
    r1 & 0xFFFF_FFFF
}

/// The ACCEPT reply's peer port (the high half).
pub const fn accept_peer_port(r1: u64) -> u64 {
    r1 >> 32
}

/// Packs the RECV reply's `src_ip` and `src_port` into `r1`.
pub const fn recv_src(ip: u64, port: u64) -> u64 {
    ip | (port << 32)
}

/// Packs `SEND_TO`'s length and origin into the one argument word
/// the four-slot convention leaves (the low 16 bits the length — the
/// ceiling 1472 fits with room — the high 48 the origin
/// `src_ip | src_port<<32` the RECV reply answered).
pub const fn send_to_word(len: u64, src: u64) -> u64 {
    (src << 16) | (len & 0xFFFF)
}

/// The `SEND_TO` word's length half.
pub const fn send_to_len(a1: u64) -> u64 {
    a1 & 0xFFFF
}

/// The `SEND_TO` word's origin half (the `recv_src` shape).
pub const fn send_to_src(a1: u64) -> u64 {
    a1 >> 16
}

// ---------------------------------------------------------------------------
// Brands
// ---------------------------------------------------------------------------

/// The brand the network server's service endpoint is minted with —
/// the connect grant the loader bakes for every wired client of the
/// plane (the `asrv`/`tsrv`/`psrv` four-byte LE discipline; the
/// composition's `ROLE_SERVICE` grant that `NsClient` looks up).
pub const NET_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"nsrv") as u64;

/// The process manager's own door (permabi's `PM_NET_BRAND`): the only
/// badge the v6 holder words answer.
pub const NET_MANAGER_BRAND: u64 = u32::from_le_bytes(*b"ntpm") as u64;
/// The tag of an app's badge (permabi's `NET_APP_TAG`).
pub const NET_APP_TAG: u16 = u16::from_le_bytes(*b"nt");

/// An app's badge at the net door: its pid under [`NET_APP_TAG`]
/// (permabi's `net_app_brand`).
pub const fn net_app_badge(pid: u64) -> u64 {
    (NET_APP_TAG as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// The tag of a configurator's badge (permabi's `NET_CONFIG_TAG`).
pub const NET_CONFIG_TAG: u16 = u16::from_le_bytes(*b"nc");

/// The badge of the door an app of the service `netconf` gets beside its
/// `net` one: its pid under [`NET_CONFIG_TAG`] (permabi's
/// `net_config_brand`). The manager gives it to administrators' programs.
pub const fn net_config_badge(pid: u64) -> u64 {
    (NET_CONFIG_TAG as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// Whether `badge` may change the interface's configuration.
pub const fn is_config_badge(badge: u64) -> bool {
    badge >> 48 == NET_CONFIG_TAG as u64
}

/// Whether `badge` is an app's (the manager decides its holdings).
pub const fn is_app_badge(badge: u64) -> bool {
    badge >> 48 == NET_APP_TAG as u64
}

// ---------------------------------------------------------------------------
// Host tests: the wire contract pinned (the frozen-ABI discipline —
// these bytes are the protocol, not the implementation).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn dial_packs_the_address_words() {
        let req = Request::dial(0x77, ip_pack(10, 1, 2, 3), 88, 8899);
        assert_eq!(req.data(), [NS_OP_DIAL, 0x77, ip_pack(10, 1, 2, 3), 88 | (8899 << 32)]);
        let back = Request::decode(&req.data());
        assert_eq!(back, req);
        assert_eq!(ip_unpack(ip_pack(10, 1, 2, 3)), (10, 1, 2, 3));
    }

    #[test]
    fn every_op_round_trips_through_the_slots() {
        for req in [
            Request::send(1, 0x22, 128),
            Request::recv(2, 0x22, 1472),
            Request::close(3, 0x22),
            Request::poll(4, 0x22),
            Request::listen(5, 8899),
            Request::send_to(6, 0x22, 128, recv_src(ip_pack(10, 0, 0, 2), 5000)),
        ] {
            assert_eq!(Request::decode(&req.data()), req);
        }
        // The v2 words' own packing discipline: the low half the
        // length, the high half the origin (the RECV reply's word).
        let src = recv_src(ip_pack(192, 168, 0, 9), 8899);
        let word = send_to_word(1472, src);
        assert_eq!((send_to_len(word), send_to_src(word)), (1472, src));
        // The v3 stream words ride the same slots — every shape round
        // trips, and the accept peer's packing mirrors RECV's own.
        for req in [
            Request::stream_dial(7, ip_pack(10, 1, 2, 3), 80, 51000),
            Request::stream_listen(8, 7),
            Request::stream_accept(9, 0x41),
            Request::stream_send(10, 0x41, 512),
            Request::stream_recv(11, 0x41, 512),
            Request::stream_state(12, 0x41),
        ] {
            assert_eq!(Request::decode(&req.data()), req);
        }
        assert_eq!((accept_peer_ip(src), accept_peer_port(src)), (ip_pack(192, 168, 0, 9), 8899));
    }

    #[test]
    fn the_v2_words_append_to_the_frozen_table() {
        // The frozen-ABI discipline: v1's words keep their numbers,
        // v2's land at the end of the table — the version word
        // tells the peers apart.
        assert_eq!(
            (NS_OP_DIAL, NS_OP_SEND, NS_OP_RECV, NS_OP_CLOSE, NS_OP_POLL),
            (1, 2, 3, 4, 5)
        );
        assert_eq!((NS_OP_LISTEN, NS_OP_SEND_TO), (6, 7));
        // v2's own word keeps its history in the v3 era: the frozen
        // table's numbers stay, the version word moved on (v3's own
        // test pins it).
    }

    #[test]
    fn the_v3_stream_words_append_to_the_frozen_table() {
        // The frozen-ABI discipline again: v2's words keep their
        // numbers, v3's land at the table's end — CLOSE (4) serves
        // both planes (the lane's own release word).
        assert_eq!((NS_OP_STREAM_DIAL, NS_OP_STREAM_LISTEN, NS_OP_STREAM_ACCEPT), (8, 9, 10));
        assert_eq!((NS_OP_STREAM_SEND, NS_OP_STREAM_RECV, NS_OP_STREAM_STATE), (11, 12, 13));
        assert_eq!((E_CLOSED, E_NOT_STREAM), (8, 9));
        assert!(VERSION >= 3);
        assert_eq!(MAX_STREAM, 4096);
        // The state words' own row: connecting/established/closed and
        // the readiness bits — the poll probe's stream sibling.
        assert_eq!((STREAM_CONNECTING, STREAM_ESTABLISHED, STREAM_CLOSED), (1, 2, 3));
        assert_eq!((STREAM_READABLE, STREAM_WRITABLE), (1, 2));
        // The statuses stay distinct (the v3 row joins the pinned set).
        let codes = [
            NS_OK, E_BAD_OPCODE, E_BAD_HANDLE, E_TOO_SMALL, E_EMPTY, E_REFUSED, E_TOO_LARGE,
            E_BAD_ARGS, E_CLOSED, E_NOT_STREAM,
        ];
        for (i, c) in codes.iter().enumerate() {
            for d in codes.iter().skip(i + 1) {
                assert_ne!(c, d, "status codes must never collide");
            }
        }
    }

    #[test]
    fn the_v5_wake_word_appends_to_the_frozen_table() {
        assert_eq!(NS_OP_SET_WAKE, 17);
        assert!(VERSION >= 6);
        assert_eq!((NS_OP_GIVE, NS_OP_CLONE, NS_OP_KEEP, NS_OP_DROP), (18, 19, 20, 21));
        let req = Request::set_wake(9);
        assert_eq!(Request::decode(&req.data()), req);
    }

    #[test]
    fn the_v4_resolver_words_append_to_the_frozen_table() {
        assert_eq!((NS_OP_DNS_START, NS_OP_DNS_POLL, NS_OP_IFACE_INFO), (14, 15, 16));
        assert_eq!(E_NOT_FOUND, 10);
        assert!(VERSION >= 4);
        for req in [Request::dns_start(1, 11), Request::dns_poll(2, 0x41), Request::iface_info(3)] {
            assert_eq!(Request::decode(&req.data()), req);
        }
        let w = iface_word(ip_pack(10, 0, 2, 15), 24, IFACE_CONFIGURED | IFACE_DHCP);
        assert_eq!((iface_ip(w), iface_prefix(w)), (ip_pack(10, 0, 2, 15), 24));
        assert_ne!(w & IFACE_CONFIGURED, 0);
        assert_ne!(w & IFACE_DHCP, 0);
    }

    #[test]
    fn the_reply_rides_tag_status_first() {
        let ok = Reply::ok(0x55, 0x22, recv_src(ip_pack(192, 168, 0, 9), 8899));
        assert_eq!(ok.data(), [0x55, NS_OK, 0x22, recv_src(ip_pack(192, 168, 0, 9), 8899)]);
        assert_eq!(Reply::decode(&ok.data()), ok);
        assert_eq!(recv_src_port(ok.r1), 8899);
        let err = Reply::err(0x66, E_TOO_SMALL);
        assert_eq!(err.data(), [0x66, E_TOO_SMALL, 0, 0]);
    }

    #[test]
    fn the_statuses_are_distinct_and_ordered() {
        let codes = [
            NS_OK, E_BAD_OPCODE, E_BAD_HANDLE, E_TOO_SMALL, E_EMPTY, E_REFUSED, E_TOO_LARGE,
            E_BAD_ARGS, E_CLOSED, E_NOT_STREAM, E_NOT_FOUND, E_IN_USE, E_DENIED,
        ];
        for (i, c) in codes.iter().enumerate() {
            for d in codes.iter().skip(i + 1) {
                assert_ne!(c, d, "status codes must never collide");
            }
        }
    }

    #[test]
    fn the_ceiling_matches_the_ipv4_path_mtu() {
        // 1500 - 20 (IP) - 8 (UDP).
        assert_eq!(MAX_DGRAM, 1472);
    }

    #[test]
    fn the_service_brand_is_the_four_byte_word() {
        // The `asrv`/`tsrv`/`psrv` family's discipline: the brand rides
        // the connect grant's badge, four bytes little-endian.
        assert_eq!(NET_SERVICE_BRAND, u32::from_le_bytes(*b"nsrv") as u64);
        assert_eq!(NET_SERVICE_BRAND & 0xFFFF_FFFF_0000_0000, 0);
    }

    fn ip(o0: u8, o1: u8, o2: u8, o3: u8) -> u32 {
        ip_pack(o0, o1, o2, o3) as u32
    }

    fn manual(address: u32, prefix: u8, gateway: u32) -> NetConfig {
        NetConfig { manual: true, address, prefix, gateway, dns: [0; NET_DNS_MAX] }
    }

    #[test]
    fn a_configuration_must_make_a_working_interface() {
        let home = manual(ip(192, 168, 1, 20), 24, ip(192, 168, 1, 1));
        for good in [
            home,
            NetConfig::default(),
            NetConfig { dns: [ip(9, 9, 9, 9), ip(1, 1, 1, 1), 0], ..NetConfig::default() },
            NetConfig { dns: [ip(9, 9, 9, 9); 3], ..home },
            manual(ip(10, 0, 0, 1), 8, 0),
            // A link of two has no broadcast, a lone host no neighbours.
            manual(ip(10, 0, 0, 0), 31, ip(10, 0, 0, 1)),
            manual(ip(10, 0, 0, 0), 32, 0),
            // The third octet is part of the host's number here.
            manual(ip(10, 0, 1, 0), 22, ip(10, 0, 3, 254)),
        ] {
            assert_eq!(good.check(), Ok(()), "{good:?}");
            assert_eq!(NetConfig::decode(&good.encode()), Some(good));
        }
        use BadConfig::*;
        for (bad, why) in [
            (manual(0, 24, 0), Address),
            (manual(ip(127, 0, 0, 1), 8, 0), Address),
            (manual(ip(239, 1, 1, 1), 24, 0), Address),
            (manual(ip(192, 168, 1, 0), 24, 0), Address),
            (manual(ip(192, 168, 1, 255), 24, 0), Address),
            (manual(ip(10, 0, 3, 255), 22, 0), Address),
            (manual(home.address, 0, 0), Prefix),
            (manual(home.address, 33, 0), Prefix),
            (manual(home.address, 24, home.address), Gateway),
            (manual(home.address, 24, ip(192, 168, 2, 1)), Gateway),
            (manual(ip(10, 0, 0, 5), 32, ip(10, 0, 0, 1)), Gateway),
            (NetConfig { address: home.address, ..NetConfig::default() }, Address),
            (NetConfig { gateway: home.gateway, ..NetConfig::default() }, Gateway),
            (NetConfig { dns: [0, ip(1, 1, 1, 1), 0], ..home }, Dns),
            (NetConfig { dns: [ip(0, 1, 1, 1), 0, 0], ..home }, Dns),
        ] {
            assert_eq!(bad.check(), Err(why), "{bad:?}");
            assert_eq!(NetConfig::decode(&bad.encode()), None, "{bad:?}");
        }
    }

    #[test]
    fn a_damaged_configuration_is_none() {
        let bytes = manual(ip(10, 0, 0, 7), 24, 0).encode();
        assert_eq!(NetConfig::decode(&bytes[..31]), None);
        assert_eq!(NetConfig::decode(&[0; 32]), None);
        for (at, value) in [(0, b'X'), (3, 0), (3, 3), (9, 1), (28, 1)] {
            let mut torn = bytes;
            torn[at] = value;
            assert_eq!(NetConfig::decode(&torn), None, "byte {at}");
        }
    }

    #[test]
    fn the_state_travels_with_its_configuration() {
        let state = NetState {
            config: manual(ip(10, 0, 0, 7), 24, ip(10, 0, 0, 1)),
            flags: NET_STATE_CONFIGURED | NET_STATE_KEPT,
            mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
            address: ip(10, 0, 0, 7),
            prefix: 24,
            gateway: ip(10, 0, 0, 1),
            dns: [ip(9, 9, 9, 9), 0, 0],
        };
        let bytes = state.encode();
        assert_eq!(NetState::decode(&bytes), Some(state));
        // The places C reads (libnomad-c's net.c).
        assert_eq!((bytes[3], bytes[4], bytes[7], bytes[8], bytes[32]), (2, 10, 7, 24, 3));
        assert_eq!((&bytes[36..42], bytes[44], bytes[48], bytes[56]), (&state.mac[..], 10, 24, 9));
    }

    #[test]
    fn a_configurators_badge_is_no_apps() {
        let badge = net_config_badge(0x1234);
        assert!(is_config_badge(badge) && !is_app_badge(badge));
        assert!(!is_config_badge(net_app_badge(0x1234)) && !is_config_badge(NET_MANAGER_BRAND));
    }
}
