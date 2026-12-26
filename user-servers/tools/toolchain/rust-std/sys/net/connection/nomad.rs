//! Sockets over srv-net (nomad_rt::net). IPv4 only; srv-net has no
//! half-close and no socket options, and those say `Unsupported`.
use super::each_addr;
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut};
use crate::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, ToSocketAddrs};
use crate::sync::atomic::{Atomic, AtomicBool, AtomicU64, Ordering};
use crate::sync::{Arc, Mutex, PoisonError};
use crate::sys::unsupported;
use crate::time::Duration;
use crate::{fmt, iter};
use nomad_rt::net::{self as native, Error, Wait, wire};

fn error(e: Error) -> io::Error {
    use io::ErrorKind as K;
    let (kind, text) = match e {
        Error::Denied => (K::PermissionDenied, "this program was not granted the network"),
        Error::Transport => (K::NetworkDown, "the network server does not answer"),
        Error::TimedOut => (K::TimedOut, "timed out"),
        Error::WouldBlock => return K::WouldBlock.into(),
        Error::Refused => (K::ConnectionRefused, "connection refused or not answered"),
        Error::Status(wire::E_BAD_HANDLE) => (K::ConnectionReset, "the network server started again"),
        Error::Status(wire::E_REFUSED) => (K::ResourceBusy, "the network server refused: no address, or too many sockets"),
        Error::Status(wire::E_CLOSED) => (K::BrokenPipe, "the connection is closed"),
        Error::Status(wire::E_NOT_FOUND) => (K::HostUnreachable, "no address for this name"),
        Error::Status(wire::E_IN_USE) => (K::AddrInUse, "address in use"),
        Error::Status(wire::E_TOO_LARGE | wire::E_BAD_ARGS) => (K::InvalidInput, "the network server refused the arguments"),
        Error::Status(_) => (K::Other, "the network server reported an error"),
    };
    io::Error::new(kind, text)
}

fn v4(addr: &SocketAddr) -> io::Result<([u8; 4], u16)> {
    match addr {
        SocketAddr::V4(a) => Ok((a.ip().octets(), a.port())),
        SocketAddr::V6(_) => Err(io::const_error!(io::ErrorKind::Unsupported, "Nomad has no IPv6")),
    }
}

fn addr(ip: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))
}

/// This machine's address on the wire is srv-net's to choose.
fn local(port: u16) -> SocketAddr {
    addr([0; 4], port)
}

/// A timeout in nanoseconds; 0 waits for ever.
struct Timeout(Atomic<u64>);

impl Timeout {
    const fn none() -> Self {
        Self(AtomicU64::new(0))
    }
    fn set(&self, d: Option<Duration>) -> io::Result<()> {
        if d.is_some_and(|d| d.is_zero()) {
            return Err(io::Error::ZERO_TIMEOUT);
        }
        let ns = d.map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        self.0.store(ns, Ordering::Relaxed);
        Ok(())
    }
    fn get(&self) -> Option<Duration> {
        match self.0.load(Ordering::Relaxed) {
            0 => None,
            ns => Some(Duration::from_nanos(ns)),
        }
    }
}

/// What the clones of a socket share.
struct Shared {
    socket: native::Socket,
    port: u16,
    nonblocking: Atomic<bool>,
    read: Timeout,
    write: Timeout,
    shut_read: Atomic<bool>,
}

impl Shared {
    fn new(socket: native::Socket, port: u16) -> Arc<Self> {
        Arc::new(Self {
            socket,
            port,
            nonblocking: AtomicBool::new(false),
            read: Timeout::none(),
            write: Timeout::none(),
            shut_read: AtomicBool::new(false),
        })
    }
    fn wait(&self, timeout: &Timeout) -> Wait {
        if self.nonblocking.load(Ordering::Relaxed) {
            return Wait::No;
        }
        timeout.get().map_or(Wait::Forever, Wait::For)
    }
}

pub struct TcpStream {
    shared: Arc<Shared>,
    peer: SocketAddr,
}

impl TcpStream {
    pub fn connect<A: ToSocketAddrs>(to: A) -> io::Result<TcpStream> {
        each_addr(to, |to| Self::dial(to, Wait::Forever))
    }

    pub fn connect_timeout(to: &SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        if timeout.is_zero() {
            return Err(io::Error::ZERO_TIMEOUT);
        }
        Self::dial(to, Wait::For(timeout))
    }

    fn dial(to: &SocketAddr, wait: Wait) -> io::Result<TcpStream> {
        let (ip, port) = v4(to)?;
        let (socket, from) = native::Socket::dial(ip, port, wait).map_err(error)?;
        Ok(Self { shared: Shared::new(socket, from), peer: *to })
    }

    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.shared.read.set(d)
    }

    pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.shared.write.set(d)
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(self.shared.read.get())
    }

    pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(self.shared.write.get())
    }

    pub fn peek(&self, _: &mut [u8]) -> io::Result<usize> {
        unsupported()
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let s = &self.shared;
        if s.shut_read.load(Ordering::Relaxed) {
            return Ok(0);
        }
        s.socket.recv(buf, s.wait(&s.read)).map_err(error)
    }

    pub fn read_buf(&self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        io::default_read_buf(|b| self.read(b), cursor)
    }

    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        io::default_read_vectored(|b| self.read(b), bufs)
    }

    pub fn is_read_vectored(&self) -> bool {
        false
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let s = &self.shared;
        s.socket.send(buf, s.wait(&s.write)).map_err(error)
    }

    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        io::default_write_vectored(|b| self.write(b), bufs)
    }

    pub fn is_write_vectored(&self) -> bool {
        false
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        Ok(local(self.shared.port))
    }

    /// Closing the write half alone would leave a peer that waits for
    /// its end waiting for ever, so that is refused.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match how {
            Shutdown::Read => self.shared.shut_read.store(true, Ordering::Relaxed),
            Shutdown::Write => return unsupported(),
            Shutdown::Both => self.shared.socket.close(),
        }
        Ok(())
    }

    pub fn duplicate(&self) -> io::Result<TcpStream> {
        Ok(Self { shared: self.shared.clone(), peer: self.peer })
    }

    pub fn set_linger(&self, _: Option<Duration>) -> io::Result<()> {
        unsupported()
    }

    pub fn linger(&self) -> io::Result<Option<Duration>> {
        Ok(None)
    }

    pub fn set_keepalive(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn keepalive(&self) -> io::Result<bool> {
        Ok(false)
    }

    /// A hint: srv-net decides when a segment leaves.
    pub fn set_nodelay(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn nodelay(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn set_ttl(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn ttl(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        Ok(None)
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        self.shared.nonblocking.store(on, Ordering::Relaxed);
        Ok(())
    }
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpStream").field("port", &self.shared.port).field("peer", &self.peer).finish()
    }
}

pub struct TcpListener {
    shared: Arc<Shared>,
}

impl TcpListener {
    pub fn bind<A: ToSocketAddrs>(at: A) -> io::Result<TcpListener> {
        each_addr(at, |at| {
            let (socket, port) = native::Socket::listen(v4(at)?.1).map_err(error)?;
            Ok(Self { shared: Shared::new(socket, port) })
        })
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        Ok(local(self.shared.port))
    }

    pub fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let s = &self.shared;
        let (socket, ip, port) = s.socket.accept(s.wait(&s.read)).map_err(error)?;
        let peer = addr(ip, port);
        Ok((TcpStream { shared: Shared::new(socket, s.port), peer }, peer))
    }

    pub fn duplicate(&self) -> io::Result<TcpListener> {
        Ok(Self { shared: self.shared.clone() })
    }

    pub fn set_ttl(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn ttl(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn set_only_v6(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn only_v6(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        Ok(None)
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        self.shared.nonblocking.store(on, Ordering::Relaxed);
        Ok(())
    }
}

impl fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpListener").field("port", &self.shared.port).finish()
    }
}

pub struct UdpSocket {
    shared: Arc<Shared>,
    /// `connect`'s address: the only one `recv` hears.
    peer: Arc<Mutex<Option<SocketAddr>>>,
}

impl UdpSocket {
    pub fn bind<A: ToSocketAddrs>(at: A) -> io::Result<UdpSocket> {
        each_addr(at, |at| {
            let (socket, port) = native::Socket::datagram(v4(at)?.1).map_err(error)?;
            Ok(Self { shared: Shared::new(socket, port), peer: Arc::new(Mutex::new(None)) })
        })
    }

    fn peer(&self) -> Option<SocketAddr> {
        *self.peer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.peer().ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        Ok(local(self.shared.port))
    }

    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let s = &self.shared;
        loop {
            let (n, ip, port) = s.socket.recv_from(buf, s.wait(&s.read)).map_err(error)?;
            let from = addr(ip, port);
            if self.peer().is_none_or(|peer| peer == from) {
                return Ok((n, from));
            }
        }
    }

    pub fn peek_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        unsupported()
    }

    pub fn send_to(&self, buf: &[u8], to: &SocketAddr) -> io::Result<usize> {
        let (ip, port) = v4(to)?;
        let s = &self.shared;
        s.socket.send_to(buf, ip, port, s.wait(&s.write)).map_err(error)
    }

    pub fn duplicate(&self) -> io::Result<UdpSocket> {
        Ok(Self { shared: self.shared.clone(), peer: self.peer.clone() })
    }

    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.shared.read.set(d)
    }

    pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.shared.write.set(d)
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(self.shared.read.get())
    }

    pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(self.shared.write.get())
    }

    pub fn set_broadcast(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn broadcast(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn set_multicast_loop_v4(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_loop_v4(&self) -> io::Result<bool> {
        unsupported()
    }

    pub fn set_multicast_ttl_v4(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_ttl_v4(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn set_multicast_loop_v6(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_loop_v6(&self) -> io::Result<bool> {
        unsupported()
    }

    pub fn join_multicast_v4(&self, _: &Ipv4Addr, _: &Ipv4Addr) -> io::Result<()> {
        unsupported()
    }

    pub fn join_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn leave_multicast_v4(&self, _: &Ipv4Addr, _: &Ipv4Addr) -> io::Result<()> {
        unsupported()
    }

    pub fn leave_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn set_ttl(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn ttl(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        Ok(None)
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        self.shared.nonblocking.store(on, Ordering::Relaxed);
        Ok(())
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv_from(buf).map(|(n, _)| n)
    }

    pub fn peek(&self, _: &mut [u8]) -> io::Result<usize> {
        unsupported()
    }

    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.send_to(buf, &self.peer_addr()?)
    }

    pub fn connect<A: ToSocketAddrs>(&self, to: A) -> io::Result<()> {
        let to = each_addr(to, |to| v4(to).map(|_| *to))?;
        *self.peer.lock().unwrap_or_else(PoisonError::into_inner) = Some(to);
        Ok(())
    }
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSocket").field("port", &self.shared.port).finish()
    }
}

pub type LookupHost = iter::Once<SocketAddr>;

pub fn lookup_host(host: &str, port: u16) -> io::Result<LookupHost> {
    native::resolve(host).map(|ip| iter::once(addr(ip, port))).map_err(error)
}
