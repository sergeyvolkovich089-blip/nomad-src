//! std::net over srv-net, against `net_peer.py` on the other side:
//! `rust-net-smoke PEER-IP [NAME-TO-RESOLVE]`. The report goes to the
//! system log.
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const SECOND: Duration = Duration::from_secs(1);

fn pattern(seed: usize, len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + seed * 7) >> 3) as u8 ^ i as u8).collect()
}

/// Sends and receives at once: more than any buffer on the way holds.
fn echo(peer: &str, seed: usize, len: usize) {
    let mut to = TcpStream::connect((peer, 9001)).unwrap();
    let mut from = to.try_clone().unwrap();
    let data = pattern(seed, len);
    let want = data.clone();
    let writer = thread::spawn(move || to.write_all(&data).map(|()| to));
    let mut got = vec![0; len];
    from.read_exact(&mut got).unwrap();
    assert!(got == want, "echo {seed}: the bytes changed");
    drop(writer.join().unwrap().unwrap());
}

fn main() {
    let mut args = std::env::args().skip(1);
    let peer = args.next().expect("the peer's address");
    let step = |name: &str, at: Instant| println!("net-smoke: {name} ok, {} ms", at.elapsed().as_millis());

    let at = Instant::now();
    echo(&peer, 0, 10);
    step("tcp", at);
    let at = Instant::now();
    echo(&peer, 1, 1 << 20);
    step("tcp 1 MiB both ways", at);
    let at = Instant::now();
    let many: Vec<_> = (2..8).map(|seed| { let peer = peer.clone(); thread::spawn(move || echo(&peer, seed, 60_000)) }).collect();
    many.into_iter().for_each(|t| t.join().unwrap());
    step("tcp, six threads", at);

    // The end of the stream.
    let mut text = String::new();
    TcpStream::connect((&*peer, 9003)).unwrap().read_to_string(&mut text).unwrap();
    assert_eq!(text, "bye\n");
    // Nobody listens there.
    let refused = TcpStream::connect_timeout(&format!("{peer}:9009").parse().unwrap(), 10 * SECOND).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::ConnectionRefused, "{refused}");
    println!("net-smoke: end and refusal ok");

    // A silent peer: the wait ends by its time, or by another thread.
    let mut silent = TcpStream::connect((&*peer, 9002)).unwrap();
    silent.set_read_timeout(Some(SECOND / 2)).unwrap();
    let at = Instant::now();
    let late = silent.read(&mut [0; 8]).unwrap_err();
    assert!(matches!(late.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut), "{late}");
    assert!(at.elapsed() >= SECOND / 2 && at.elapsed() < 5 * SECOND, "{:?}", at.elapsed());
    silent.set_read_timeout(None).unwrap();
    let other = silent.try_clone().unwrap();
    let reader = thread::spawn(move || silent.read(&mut [0; 8]));
    thread::sleep(SECOND / 5);
    let at = Instant::now();
    other.shutdown(Shutdown::Both).unwrap();
    assert!(!matches!(reader.join().unwrap(), Ok(1..)));
    assert!(at.elapsed() < 2 * SECOND, "{:?}", at.elapsed());
    step("shutdown wakes a reader", at);

    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
    udp.set_read_timeout(Some(5 * SECOND)).unwrap();
    udp.send_to(b"datagram", (&*peer, 9001)).unwrap();
    let mut buf = [0; 64];
    let (n, from) = udp.recv_from(&mut buf).unwrap();
    assert_eq!((&buf[..n], from.port()), (&b"datagram"[..], 9001));
    println!("net-smoke: udp ok, from {from}");

    if let Some(name) = args.next() {
        let at = Instant::now();
        let found: Vec<_> = (&*name, 443).to_socket_addrs().unwrap().collect();
        assert!(!found.is_empty());
        step("name", at);
        assert!(("no-such-name.invalid", 443).to_socket_addrs().is_err());
    }

    // The peer calls back when it reads this line.
    let listener = TcpListener::bind("0.0.0.0:9010").unwrap();
    println!("net-smoke: listening");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = [0; 6];
        stream.read_exact(&mut line).unwrap();
        stream.write_all(&line).unwrap();
        tx.send(line).unwrap();
    });
    assert_eq!(rx.recv_timeout(30 * SECOND).expect("nobody called"), *b"hello\n");
    println!("net-smoke: PASS");
}
