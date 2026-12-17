//! The stream battery (the E round — srv-net's v3 wing): the
//! [`Socket`]'s TCP side over a scripted `NetPlane` — the dial, the
//! connect probe's state machine (connecting/established/refused),
//! the listen/accept discipline (the door re-arms, the accepted lane
//! is a fresh slot), the send/recv words (partial take, EAGAIN, the
//! FIN's EOF), and the local words (the bind-port row, the lane-less
//! refusals). The REAL stack's twin lives in srv-net's own host
//! tests (the real smoltcp over a loopback cable — the strongest seam
//! the discipline allows); this battery owns the CLIENT's half.

use mimoza_libposix::file::Ready;
use mimoza_libposix::netsock::{stream_state, NetPlane, Socket};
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
                Ok((l.state, readable, l.state == stream_state::ESTABLISHED))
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
    let mut net = StreamNet::default();
    let s = Socket::new(1, 0, true);
    // A lane-less slot: the probe refuses ENOTCONN.
    assert_eq!(s.connected(&mut net), Err(Errno::NoTConn));
    // The dial: the probe answers still-connecting.
    s.connect([10, 0, 0, 1], 80, &mut net).unwrap();
    assert_eq!(s.connected(&mut net), Ok(false));
    // The handshake lands (the script's word): established.
    let handle = s.lane().unwrap();
    net.lanes.get_mut(&handle).unwrap().state = stream_state::ESTABLISHED;
    assert_eq!(s.connected(&mut net), Ok(true));
    // A refused dial: the closed lane's word.
    net.lanes.get_mut(&handle).unwrap().state = stream_state::CLOSED;
    assert_eq!(s.connected(&mut net), Err(Errno::ConnRefused));
}

/// The listen/accept discipline: the bind-port word first (the local
/// row — the server round trip is the listen's), the accept's fresh
/// slot with the peer home, the EAGAIN when nothing landed.
#[test]
fn the_stream_listen_and_accept() {
    let mut net = StreamNet::default();
    let s = Socket::new(2, 0, true);
    // listen before bind: EINVAL (the door has no word).
    assert_eq!(s.listen(&mut net), Err(Errno::InVal));
    // The bind's local word, then the listen's server word.
    s.bind(8080, &mut net).unwrap();
    s.listen(&mut net).unwrap();
    // Nothing landed: EAGAIN.
    assert_eq!(s.accept(9, &mut net).map(|_| ()), Err(Errno::Again));
    // A connection lands on the door: the accept answers a fresh slot
    // with the peer home.
    let door = s.lane().unwrap();
    net.doors.entry(8080).or_default().push((door, [10, 0, 0, 9], 51000));
    let lane = s.accept(10, &mut net).unwrap();
    assert_ne!(lane.lane(), s.lane(), "the accepted lane is its own slot");
    assert_eq!(lane.peer(), Some(([10, 0, 0, 9], 51000)));
    // The door keeps listening (the fresh-listener discipline): a
    // second landed connection answers a second fresh slot.
    net.doors.entry(8080).or_default().push((door, [10, 0, 0, 8], 51001));
    let lane2 = s.accept(11, &mut net).unwrap();
    assert_ne!(lane2.lane(), lane.lane());
}

/// The send/recv words: the partial take, the EAGAIN nothing-yet, the
/// FIN's drained EOF — and the lane-less refusals.
#[test]
fn the_stream_send_recv_words() {
    let mut net = StreamNet::default();
    let s = Socket::new(3, 0, true);
    // A lane-less slot: ENOTCONN on both words.
    assert_eq!(s.send(b"x", None, &mut net), Err(Errno::NoTConn));
    assert_eq!(s.recv(&mut [0u8; 8], &mut net), Err(Errno::NoTConn));
    // Dial, establish, send: the count the lane took.
    s.connect([10, 0, 0, 1], 80, &mut net).unwrap();
    assert_eq!(s.send(b"GET /", None, &mut net).unwrap(), 5);
    // The inbound queue: recv answers the bytes; a dry lane EAGAINs.
    let handle = s.lane().unwrap();
    net.lanes.get_mut(&handle).unwrap().inbound.push(b"HTTP/1.1 200 OK".to_vec());
    let mut buf = [0u8; 32];
    assert_eq!(s.recv(&mut buf, &mut net).unwrap(), (15, None));
    assert_eq!(&buf[..15], b"HTTP/1.1 200 OK");
    assert_eq!(s.recv(&mut buf, &mut net), Err(Errno::Again));
    // The FIN's drained end: the plain 0 (the EOF word).
    net.lanes.get_mut(&handle).unwrap().state = stream_state::CLOSED;
    assert_eq!(s.recv(&mut buf, &mut net), Ok((0, None)));
}

/// The datagram slots stay whole: the stream wing never touches the
/// lazy-dial words (the full battery's row — pinned here as the
/// v3-mix wall's sibling).
#[test]
fn the_datagram_slots_ride_as_before() {
    let mut net = StreamNet::default();
    let s = Socket::new(4, 0, false);
    // The datagram row's own connect word rides the dial (the
    // established script — the fake's datagram answer).
    s.connect([10, 0, 0, 1], 53, &mut net).unwrap();
    // The stream probe on a datagram lane: the state word's answer
    // (the fake scripts it established — the CLIENT's honest word is
    // srv-net's E_NOT_STREAM; the table rides whatever the plane
    // answers).
    let _ = s.connected(&mut net);
    // The peer word home.
    assert_eq!(s.peer(), Some(([10, 0, 0, 1], 53)));
}

/// B.2 (2026-12-12): the local words — bind port 0's ephemeral assign
/// (both lanes), shutdown's half-close bits, SO_ERROR's take-and-clear
/// after the dead connect probe.
#[test]
fn the_local_half_close_and_error_words() {
    let mut net = StreamNet::default();
    let s = Socket::new(5, 0, true);
    // bind port 0: the ephemeral word, readable back (stream lane).
    s.bind(0, &mut net).unwrap();
    assert!(s.port() >= 49152);
    // The datagram bind's port 0 too.
    let d = Socket::new(6, 0, false);
    d.bind(0, &mut net).unwrap();
    assert!(d.port() >= 49152);
    // The dead probe lands in SO_ERROR; the take clears it.
    s.connect([10, 0, 0, 1], 80, &mut net).unwrap();
    let h = s.lane().unwrap();
    net.lanes.get_mut(&h).unwrap().state = stream_state::CLOSED;
    assert_eq!(s.connected(&mut net), Err(Errno::ConnRefused));
    assert_eq!(s.take_error(Some(&mut net)), 111);
    assert_eq!(s.take_error(Some(&mut net)), 0);
    // shutdown: SHUT_WR sends EPIPE, SHUT_RD reads EOF (datagram).
    let d2 = Socket::new(7, 0, false);
    d2.connect([10, 0, 0, 1], 53, &mut net).unwrap();
    d2.shutdown(1).unwrap();
    assert_eq!(d2.send(b"x", None, &mut net), Err(Errno::Pipe));
    assert_eq!(d2.send(b"x", Some(([10, 0, 0, 1], 53)), &mut net), Err(Errno::Pipe));
    d2.shutdown(0).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(d2.recv(&mut buf, &mut net).unwrap(), (0, None));
    assert_eq!(d2.shutdown(9), Err(Errno::InVal));
    // The stream lane's own bits.
    s.shutdown(2).unwrap();
    assert_eq!(s.send(b"x", None, &mut net), Err(Errno::Pipe));
    assert_eq!(s.recv(&mut buf, &mut net).unwrap(), (0, None));
}

/// A non-blocking `connect`: `poll` and `SO_ERROR` tell the outcome to a
/// program that never asks again by `connect`.
#[test]
fn a_refused_connect_is_told_by_poll_and_so_error() {
    let mut net = StreamNet::default();
    let s = Socket::new(1, 0, true);
    s.connect([10, 0, 0, 1], 80, &mut net).unwrap();
    assert_eq!(s.ready(&mut net), Ready::default());
    assert_eq!(s.take_error(Some(&mut net)), 0);
    net.lanes.get_mut(&s.lane().unwrap()).unwrap().state = stream_state::CLOSED;
    let r = s.ready(&mut net);
    assert!(r.err && r.hup && !r.write);
    assert_eq!(s.take_error(Some(&mut net)), Errno::ConnRefused.code());
    assert_eq!(s.take_error(Some(&mut net)), 0);
}

/// A connection that ended is not a connection that failed.
#[test]
fn a_hang_up_is_no_socket_error() {
    let mut net = StreamNet::default();
    let s = Socket::new(1, 0, true);
    s.connect([10, 0, 0, 1], 80, &mut net).unwrap();
    // It answered and hung up before anybody asked.
    let lane = net.lanes.get_mut(&s.lane().unwrap()).unwrap();
    lane.state = stream_state::CLOSED;
    lane.inbound.push(b"bye".to_vec());
    assert_eq!(s.connected(&mut net), Ok(true));
    assert_eq!(s.take_error(Some(&mut net)), 0);
    let mut buf = [0u8; 8];
    assert_eq!(s.recv(&mut buf, &mut net).unwrap().0, 3);
    let r = s.ready(&mut net);
    assert!(r.read && r.hup && !r.err);
}

/// `bind` before a TCP `connect` picks the local port; a second `listen`
/// opens no second door.
#[test]
fn a_bound_port_is_kept() {
    let mut net = StreamNet::default();
    let s = Socket::new(1, 0, true);
    s.bind(4000, &mut net).unwrap();
    s.connect([10, 0, 0, 1], 80, &mut net).unwrap();
    assert_eq!(s.port(), 4000);
    let door = Socket::new(2, 0, true);
    door.bind(4001, &mut net).unwrap();
    door.listen(&mut net).unwrap();
    let lane = door.lane();
    door.listen(&mut net).unwrap();
    assert_eq!(door.lane(), lane);
}

/// `bind`, then `connect` on UDP: `send` has somebody to send to.
#[test]
fn a_bound_datagram_socket_can_be_aimed() {
    let mut net = StreamNet::default();
    let s = Socket::new(1, 0, false);
    s.bind(4000, &mut net).unwrap();
    assert_eq!(s.send(b"x", None, &mut net), Err(Errno::NoTConn));
    s.connect([10, 0, 0, 1], 53, &mut net).unwrap();
    assert_eq!(s.send(b"x", None, &mut net), Ok(1));
}

/// PM v13: what a socket hands a child (its row's kind bits and cursor
/// word) rebuilds it there: the same lane, ports and peer.
#[test]
fn a_socket_crosses_with_its_state() {
    use mimoza_libposix::file::FileOps;
    let mut net = StreamNet::default();
    let s = Socket::new(7, 0, true);
    s.bind(0, &mut net).unwrap();
    s.connect([10, 0, 0, 1], 80, &mut net).unwrap();
    s.shutdown(1).unwrap();
    let bits = s.inherit_kind().unwrap();
    let c = Socket::adopted(9, 0, bits, s.inherit_handle().unwrap(), s.inherit_cursor().unwrap());
    assert!(c.is_stream());
    assert_eq!(c.lane(), s.lane());
    assert_eq!(c.port(), s.port());
    assert_eq!(c.peer(), Some(([10, 0, 0, 1], 80)));
    assert_eq!(c.send(b"x", None, &mut net), Err(Errno::Pipe), "the write half stayed shut");
}
