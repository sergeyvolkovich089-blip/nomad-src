//! The stream battery (the E round — srv-net's v3 wing): the
//! `SockTable`'s TCP rows over a scripted `NetPlane` — the dial, the
//! connect probe's state machine (connecting/established/refused),
//! the listen/accept discipline (the door re-arms, the accepted lane
//! is a fresh slot), the send/recv words (partial take, EAGAIN, the
//! FIN's EOF), and the local words (the bind-port row, the lane-less
//! refusals). The REAL stack's twin lives in srv-net's own host
//! tests (the real smoltcp over a loopback cable — the strongest seam
//! the discipline allows); this battery owns the CLIENT's half.

use mimoza_libposix::netsock::{stream_state, NetPlane, SockTable};
use mimoza_libposix::Errno;
use std::collections::BTreeMap;
use std::vec::Vec;

// ---------------------------------------------------------------------------
// The scripted stream net
// ---------------------------------------------------------------------------

/// One scripted lane: the state word, the inbound queue, the send
/// ledger's counter.
#[derive(Clone)]
struct Lane {
    state: u8,
    inbound: Vec<Vec<u8>>,
    sent: usize,
}

/// The scripted net: the datagram rows stay default (the full battery
/// owns them); the stream rows answer from the lane table.
#[derive(Default)]
struct StreamNet {
    lanes: BTreeMap<u64, Lane>,
    next: u64,
    /// The doors: port → (handle, queued landed connections).
    doors: BTreeMap<u16, Vec<(u64, [u8; 4], u16)>>,
}

impl StreamNet {
    fn dial_lane(&mut self, state: u8) -> u64 {
        self.next += 1;
        let h = self.next;
        self.lanes.insert(h, Lane { state, inbound: Vec::new(), sent: 0 });
        h
    }
}

impl NetPlane for StreamNet {
    fn dial(&mut self, _src: u16, _dst: [u8; 4], _dst_port: u16) -> Result<u64, Errno> {
        Ok(self.dial_lane(stream_state::ESTABLISHED))
    }
    fn listen(&mut self, _port: u16) -> Result<u64, Errno> {
        Ok(self.dial_lane(stream_state::ESTABLISHED))
    }
    fn send(&mut self, handle: u64, data: &[u8]) -> Result<usize, Errno> {
        if let Some(l) = self.lanes.get_mut(&handle) {
            l.sent += data.len();
        }
        Ok(data.len())
    }
    fn send_to(&mut self, handle: u64, _dst: [u8; 4], _p: u16, data: &[u8]) -> Result<usize, Errno> {
        if let Some(l) = self.lanes.get_mut(&handle) {
            l.sent += data.len();
        }
        Ok(data.len())
    }
    fn recv(&mut self, _handle: u64, _out: &mut [u8]) -> Result<(usize, [u8; 4], u16), Errno> {
        Err(Errno::Again)
    }
    fn poll(&mut self, _handle: u64) -> Result<bool, Errno> {
        Ok(false)
    }
    fn close(&mut self, _handle: u64) -> Result<(), Errno> {
        Ok(())
    }

    // -- the stream wing -----------------------------------------------

    fn stream_dial(&mut self, _src: u16, dst: [u8; 4], dst_port: u16) -> Result<u64, Errno> {
        let h = self.dial_lane(stream_state::CONNECTING);
        let _ = (dst, dst_port);
        Ok(h)
    }
    fn stream_listen(&mut self, port: u16) -> Result<u64, Errno> {
        self.next += 1;
        let h = self.next;
        self.lanes.insert(h, Lane { state: stream_state::ESTABLISHED, inbound: Vec::new(), sent: 0 });
        self.doors.entry(port).or_default();
        Ok(h)
    }
    fn stream_accept(&mut self, handle: u64) -> Result<(u64, [u8; 4], u16), Errno> {
        // The door's queue: any port whose door handle matches.
        let mut found: Option<([u8; 4], u16)> = None;
        for queue in self.doors.values_mut() {
            if let Some(front) = queue.first() {
                if front.0 == handle {
                    found = Some((front.1, front.2));
                    queue.remove(0);
                    break;
                }
            }
        }
        match found {
            Some((ip, port)) => {
                let lane = self.dial_lane(stream_state::ESTABLISHED);
                Ok((lane, ip, port))
            }
            None => Err(Errno::Again),
        }
    }
    fn stream_send(&mut self, handle: u64, data: &[u8]) -> Result<usize, Errno> {
        match self.lanes.get_mut(&handle) {
            Some(l) => {
                l.sent += data.len();
                Ok(data.len())
            }
            None => Err(Errno::BadF),
        }
    }
    fn stream_recv(&mut self, handle: u64, out: &mut [u8]) -> Result<usize, Errno> {
        match self.lanes.get_mut(&handle) {
            Some(l) => match l.inbound.pop() {
                Some(bytes) => {
                    let n = bytes.len().min(out.len());
                    out[..n].copy_from_slice(&bytes[..n]);
                    Ok(n)
                }
                None => {
                    if l.state == stream_state::CLOSED {
                        Ok(0) // the FIN's drained end — the EOF word
                    } else {
                        Err(Errno::Again)
                    }
                }
            },
            None => Err(Errno::BadF),
        }
    }
    fn stream_state(&mut self, handle: u64) -> Result<(u8, bool, bool), Errno> {
        match self.lanes.get(&handle) {
            Some(l) => {
                let readable = !l.inbound.is_empty();
                Ok((l.state, readable, true))
            }
            None => Err(Errno::BadF),
        }
    }
}

// ---------------------------------------------------------------------------
// The battery
// ---------------------------------------------------------------------------

/// The connect probe's state machine: connecting → established, the
/// refused lane's word, the lane-less refusal.
#[test]
fn the_stream_connect_probe() {
    let mut t = SockTable::new();
    let mut net = StreamNet::default();
    let s = t.alloc();
    // A lane-less slot: the probe refuses ENOTCONN.
    assert_eq!(t.stream_connected(s, &mut net), Err(Errno::NoTConn));
    // The dial: the probe answers still-connecting.
    t.stream_connect(s, [10, 0, 0, 1], 80, &mut net).unwrap();
    assert_eq!(t.stream_connected(s, &mut net), Ok(false));
    // The handshake lands (the script's word): established.
    let handle = t.row_handle(s).unwrap();
    net.lanes.get_mut(&handle).unwrap().state = stream_state::ESTABLISHED;
    assert_eq!(t.stream_connected(s, &mut net), Ok(true));
    // A refused dial: the closed lane's word.
    net.lanes.get_mut(&handle).unwrap().state = stream_state::CLOSED;
    assert_eq!(t.stream_connected(s, &mut net), Err(Errno::ConnRefused));
}

/// The listen/accept discipline: the bind-port word first (the local
/// row — the server round trip is the listen's), the accept's fresh
/// slot with the peer home, the EAGAIN when nothing landed.
#[test]
fn the_stream_listen_and_accept() {
    let mut t = SockTable::new();
    let mut net = StreamNet::default();
    let s = t.alloc();
    // listen before bind: EINVAL (the door has no word).
    assert_eq!(t.stream_listen(s, &mut net), Err(Errno::InVal));
    // The bind's local word, then the listen's server word.
    t.bind_port(s, 8080).unwrap();
    t.stream_listen(s, &mut net).unwrap();
    // Nothing landed: EAGAIN.
    assert_eq!(t.stream_accept(s, &mut net), Err(Errno::Again));
    // A connection lands on the door: the accept answers a fresh slot
    // with the peer home.
    let door = t.row_handle(s).unwrap();
    net.doors.entry(8080).or_default().push((door, [10, 0, 0, 9], 51000));
    let (lane, ip, port) = t.stream_accept(s, &mut net).unwrap();
    assert_ne!(lane, s, "the accepted lane is its own slot");
    assert_eq!((ip, port), ([10, 0, 0, 9], 51000));
    // The door keeps listening (the fresh-listener discipline): a
    // second landed connection answers a second fresh slot.
    net.doors.entry(8080).or_default().push((door, [10, 0, 0, 8], 51001));
    let (lane2, _, _) = t.stream_accept(s, &mut net).unwrap();
    assert_ne!(lane2, lane);
}

/// The send/recv words: the partial take, the EAGAIN nothing-yet, the
/// FIN's drained EOF — and the lane-less refusals.
#[test]
fn the_stream_send_recv_words() {
    let mut t = SockTable::new();
    let mut net = StreamNet::default();
    let s = t.alloc();
    // A lane-less slot: ENOTCONN on both words.
    assert_eq!(t.stream_send(s, b"x", &mut net), Err(Errno::NoTConn));
    assert_eq!(t.stream_recv(s, &mut [0u8; 8], &mut net), Err(Errno::NoTConn));
    // Dial, establish, send: the count the lane took.
    t.stream_connect(s, [10, 0, 0, 1], 80, &mut net).unwrap();
    assert_eq!(t.stream_send(s, b"GET /", &mut net).unwrap(), 5);
    // The inbound queue: recv answers the bytes; a dry lane EAGAINs.
    let handle = t.row_handle(s).unwrap();
    net.lanes.get_mut(&handle).unwrap().inbound.push(b"HTTP/1.1 200 OK".to_vec());
    let mut buf = [0u8; 32];
    assert_eq!(t.stream_recv(s, &mut buf, &mut net).unwrap(), 15);
    assert_eq!(&buf[..15], b"HTTP/1.1 200 OK");
    assert_eq!(t.stream_recv(s, &mut buf, &mut net), Err(Errno::Again));
    // The FIN's drained end: the plain 0 (the EOF word).
    net.lanes.get_mut(&handle).unwrap().state = stream_state::CLOSED;
    assert_eq!(t.stream_recv(s, &mut buf, &mut net), Ok(0));
}

/// The datagram slots stay whole: the stream wing never touches the
/// lazy-dial words (the full battery's row — pinned here as the
/// v3-mix wall's sibling).
#[test]
fn the_datagram_slots_ride_as_before() {
    let mut t = SockTable::new();
    let mut net = StreamNet::default();
    let s = t.alloc();
    // The datagram row's own connect word rides the dial (the
    // established script — the fake's datagram answer).
    t.connect(s, [10, 0, 0, 1], 53, &mut net).unwrap();
    // The stream probe on a datagram lane: the state word's answer
    // (the fake scripts it established — the CLIENT's honest word is
    // srv-net's E_NOT_STREAM; the table rides whatever the plane
    // answers).
    let _ = t.stream_connected(s, &mut net);
    // The peer word home.
    assert_eq!(t.peer(s).unwrap(), Some(([10, 0, 0, 1], 53)));
}

/// B.2 (2026-12-12): the local words — bind port 0's ephemeral assign
/// (both lanes), shutdown's half-close bits, SO_ERROR's take-and-clear
/// after the dead connect probe.
#[test]
fn the_local_half_close_and_error_words() {
    let mut t = SockTable::new();
    let mut net = StreamNet::default();
    let s = t.alloc();
    // bind port 0: the ephemeral word, readable back (stream lane).
    t.bind_port(s, 0).unwrap();
    assert!(t.bound(s).unwrap() >= 49152);
    // The datagram bind's port 0 too.
    let d = t.alloc();
    t.bind(d, 0, &mut net).unwrap();
    assert!(t.bound(d).unwrap() >= 49152);
    // The dead probe lands in SO_ERROR; the take clears it.
    t.stream_connect(s, [10, 0, 0, 1], 80, &mut net).unwrap();
    let h = t.row_handle(s).unwrap();
    net.lanes.get_mut(&h).unwrap().state = stream_state::CLOSED;
    assert_eq!(t.stream_connected(s, &mut net), Err(Errno::ConnRefused));
    assert_eq!(t.take_error(s).unwrap(), 111);
    assert_eq!(t.take_error(s).unwrap(), 0);
    // shutdown: SHUT_WR sends EPIPE, SHUT_RD reads EOF (datagram).
    let d2 = t.alloc();
    t.connect(d2, [10, 0, 0, 1], 53, &mut net).unwrap();
    t.shutdown(d2, 1).unwrap();
    assert_eq!(t.send(d2, b"x", &mut net), Err(Errno::Pipe));
    assert_eq!(t.send_to(d2, [10, 0, 0, 1], 53, b"x", &mut net), Err(Errno::Pipe));
    t.shutdown(d2, 0).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(t.recv(d2, &mut buf, &mut net).unwrap(), (0, [0; 4], 0));
    assert_eq!(t.shutdown(d2, 9), Err(Errno::InVal));
    // The stream lane's own bits.
    t.shutdown(s, 2).unwrap();
    assert_eq!(t.stream_send(s, b"x", &mut net), Err(Errno::Pipe));
    assert_eq!(t.stream_recv(s, &mut buf, &mut net).unwrap(), 0);
}
