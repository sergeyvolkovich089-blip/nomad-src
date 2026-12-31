//! Carries the SDK's requests: rustls over a std socket, one thread and
//! one connection per request. Dropping a request or its body closes
//! the connection, and with it the generation the user would pay for.
use std::io::{self, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::thread;
use std::time::Duration;

use anthropic::transport::{AttemptOptions, Body, HttpClient, TransportError};
use bytes::Bytes;
use futures_channel::{mpsc, oneshot};
use futures_util::{Stream, StreamExt};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::http1;

const CONNECT: Duration = Duration::from_secs(30);
/// rustls wants room for a record and the certificates' arithmetic.
const STACK: usize = 512 * 1024;

pub struct Transport {
    tls: Arc<ClientConfig>,
}

impl Transport {
    pub fn new() -> Self {
        let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        // ring has no post-quantum key exchange, hence the crate's mark.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("ring has every suite of TLS 1.2 and 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self { tls: Arc::new(tls) }
    }
}

/// The connection of a request, for the side that may drop it.
#[derive(Default)]
struct Link(Mutex<State>);

#[derive(Default)]
enum State {
    #[default]
    Connecting,
    Open(TcpStream),
    Dropped,
}

impl Link {
    /// `false`: the request was dropped while the connection was made.
    fn open(&self, stream: &TcpStream) -> io::Result<bool> {
        let mut state = self.0.lock().unwrap();
        if matches!(*state, State::Dropped) {
            return Ok(false);
        }
        *state = State::Open(stream.try_clone()?);
        Ok(true)
    }
}

struct Guard(Arc<Link>);

impl Drop for Guard {
    fn drop(&mut self) {
        let state = std::mem::replace(&mut *self.0.0.lock().unwrap(), State::Dropped);
        if let State::Open(stream) = state {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

/// A response's body as the reading thread hands it over.
struct Chunks {
    from: mpsc::UnboundedReceiver<io::Result<Bytes>>,
    _guard: Guard,
}

impl Stream for Chunks {
    type Item = io::Result<Bytes>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.from.poll_next_unpin(cx)
    }
}

type Head = Result<(http::StatusCode, http::HeaderMap), TransportError>;

impl HttpClient for Transport {
    async fn send(
        &self,
        request: http::Request<Body>,
        options: AttemptOptions,
    ) -> Result<http::Response<Body>, TransportError> {
        let (head, body) = request.into_parts();
        let body = match body.try_into_bytes() {
            Ok(bytes) => bytes,
            Err(stream) => stream.bytes().await.map_err(TransportError::other)?,
        };
        let (head_tx, head_rx) = oneshot::channel::<Head>();
        let (body_tx, body_rx) = mpsc::unbounded();
        let guard = Guard(Arc::default());
        let (tls, link) = (self.tls.clone(), guard.0.clone());
        thread::Builder::new()
            .name("request".into())
            .stack_size(STACK)
            .spawn(move || {
                let limit = options.connect_timeout.unwrap_or(CONNECT);
                exchange(&tls, &link, &head, &body, limit, head_tx, body_tx);
            })
            .map_err(TransportError::other)?;
        let (status, headers) = head_rx.await.map_err(|_| TransportError::other("the request's thread died"))??;
        let mut response = http::Response::new(Body::from_stream(Chunks { from: body_rx, _guard: guard }));
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        Ok(response)
    }
}

fn exchange(
    tls: &Arc<ClientConfig>,
    link: &Link,
    head: &http::request::Parts,
    body: &[u8],
    limit: Duration,
    answer: oneshot::Sender<Head>,
    chunks: mpsc::UnboundedSender<io::Result<Bytes>>,
) {
    let stream = match connect(tls, &head.uri, limit, |s| link.open(s)) {
        Ok(Some(stream)) => stream,
        Ok(None) => return,
        Err(e) => {
            let _ = answer.send(Err(e));
            return;
        }
    };
    let opened = (|| {
        let mut stream = BufReader::with_capacity(16 * 1024, stream);
        http1::write_request(stream.get_mut(), head, body)?;
        let (status, headers) = http1::read_head(&mut stream)?;
        let body = http1::Body::new(stream, status, &headers)?;
        io::Result::Ok((status, headers, body))
    })();
    let mut body = match opened {
        Ok((status, headers, body)) => {
            if answer.send(Ok((status, headers))).is_err() {
                return;
            }
            body
        }
        Err(e) => {
            let _ = answer.send(Err(TransportError::io(e)));
            return;
        }
    };
    loop {
        let chunk = match body.next() {
            Ok(None) => return,
            Ok(Some(bytes)) => Ok(Bytes::from(bytes)),
            Err(e) => Err(e),
        };
        let last = chunk.is_err();
        if chunks.unbounded_send(chunk).is_err() || last {
            return;
        }
    }
}

/// A TCP or a TLS stream.
trait Wire: Read + Write + Send {}
impl<T: Read + Write + Send> Wire for T {}

/// `None`: `opened` said the connection is not wanted any more.
fn connect(
    tls: &Arc<ClientConfig>,
    uri: &http::Uri,
    limit: Duration,
    opened: impl FnOnce(&TcpStream) -> io::Result<bool>,
) -> Result<Option<Box<dyn Wire>>, TransportError> {
    let host = uri.host().ok_or_else(|| TransportError::other("no host in the URL"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let secure = match uri.scheme_str() {
        Some("https") => true,
        // Only for a server the user named (`--url`): main.rs warns.
        Some("http") => false,
        _ => return Err(TransportError::other("only http and https URLs")),
    };
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let mut last = io::Error::new(io::ErrorKind::HostUnreachable, "no address for this name");
    let mut stream = None;
    for address in (host, port).to_socket_addrs().map_err(TransportError::connect)? {
        match TcpStream::connect_timeout(&address, limit) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = e,
        }
    }
    let Some(mut stream) = stream else {
        return Err(match last.kind() {
            io::ErrorKind::TimedOut => TransportError::connect_timeout(last),
            _ => TransportError::connect(last),
        });
    };
    if !opened(&stream).map_err(TransportError::connect)? {
        return Ok(None);
    }
    let _ = stream.set_nodelay(true);
    if !secure {
        return Ok(Some(Box::new(stream)));
    }
    let name = ServerName::try_from(host.to_owned()).map_err(TransportError::connect)?;
    let mut session = ClientConnection::new(tls.clone(), name).map_err(TransportError::connect)?;
    // Here, so that a certificate that does not hold is a failure to
    // connect, and not one byte of the request leaves before it.
    stream.set_read_timeout(Some(limit)).map_err(TransportError::connect)?;
    while session.is_handshaking() {
        session.complete_io(&mut stream).map_err(TransportError::connect)?;
    }
    stream.set_read_timeout(None).map_err(TransportError::connect)?;
    Ok(Some(Box::new(StreamOwned::new(session, stream))))
}

/// Asks for `url` with no key and nothing about this system: what the
/// name, the connection and the certificate say.
pub fn probe(url: &str) -> Result<(http::StatusCode, usize), String> {
    let request = http::Request::get(url).header("accept", "*/*").body(()).map_err(|e| e.to_string())?;
    let head = request.into_parts().0;
    let stream = connect(&Transport::new().tls, &head.uri, CONNECT, |_| Ok(true))
        .map_err(|e| {
            let what = e.to_string();
            let why = e.into_inner().to_string();
            if what.contains(&why) { what } else { format!("{what}: {why}") }
        })?
        .expect("nobody drops a probe");
    let mut stream = BufReader::new(stream);
    let answer = (|| {
        http1::write_request(stream.get_mut(), &head, b"")?;
        let (status, headers) = http1::read_head(&mut stream)?;
        let mut body = http1::Body::new(stream, status, &headers)?;
        let mut size = 0;
        while let Some(bytes) = body.next()? {
            size += bytes.len();
        }
        Ok((status, size))
    })();
    answer.map_err(|e: io::Error| e.to_string())
}
