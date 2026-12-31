//! HTTP/1.1, the client's half: one request per connection. Reads and
//! writes any stream, so the tests need no network.
use std::io::{self, BufRead, Read, Write};

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};

/// The most a response's status line and headers may take.
const HEAD_MAX: usize = 64 * 1024;

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("bad HTTP response: {what}"))
}

pub fn write_request(to: &mut impl Write, head: &http::request::Parts, body: &[u8]) -> io::Result<()> {
    let host = head.uri.host().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no host in the URL"))?;
    let path = head.uri.path_and_query().map_or("/", |p| p.as_str());
    let mut out = format!("{} {path} HTTP/1.1\r\n", head.method).into_bytes();
    if !head.headers.contains_key(header::HOST) {
        let port = head.uri.port().map(|p| format!(":{p}")).unwrap_or_default();
        out.extend_from_slice(format!("host: {host}{port}\r\n").as_bytes());
    }
    for (name, value) in &head.headers {
        // These two are this module's to say.
        if *name == header::CONNECTION || *name == header::CONTENT_LENGTH {
            continue;
        }
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !body.is_empty() || head.method == http::Method::POST {
        out.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"connection: close\r\n\r\n");
    out.extend_from_slice(body);
    to.write_all(&out)?;
    // The head may hold a key.
    out.fill(0);
    to.flush()
}

fn line(from: &mut impl BufRead, left: &mut usize) -> io::Result<String> {
    let mut line = Vec::new();
    let n = from.by_ref().take(*left as u64 + 1).read_until(b'\n', &mut line)?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the server closed the connection"));
    }
    *left = left.checked_sub(n).ok_or_else(|| bad("too long a head"))?;
    if line.pop() != Some(b'\n') {
        return Err(bad("cut off"));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| bad("not text"))
}

/// The status and the headers of the final response.
pub fn read_head(from: &mut impl BufRead) -> io::Result<(StatusCode, HeaderMap)> {
    let mut left = HEAD_MAX;
    loop {
        let status = line(from, &mut left)?;
        let mut words = status.split(' ');
        if !words.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
            return Err(bad("no status line"));
        }
        let code = words.next().and_then(|c| c.parse::<StatusCode>().ok()).ok_or_else(|| bad("no status"))?;
        let mut headers = HeaderMap::new();
        loop {
            let field = line(from, &mut left)?;
            if field.is_empty() {
                break;
            }
            let (name, value) = field.split_once(':').ok_or_else(|| bad("a header without a colon"))?;
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| bad("a header's name"))?;
            let value = HeaderValue::from_str(value.trim()).map_err(|_| bad("a header's value"))?;
            headers.append(name, value);
        }
        // 100 Continue and its kin come before the answer.
        if !code.is_informational() {
            return Ok((code, headers));
        }
    }
}

enum Framing {
    Length(u64),
    /// What is left of the current chunk; `None` before its size line.
    Chunked(Option<u64>),
    UntilClose,
    Done,
}

/// The body of a response, without its framing.
pub struct Body<R> {
    from: R,
    framing: Framing,
}

impl<R: BufRead> Body<R> {
    pub fn new(from: R, status: StatusCode, headers: &HeaderMap) -> io::Result<Self> {
        let chunked = headers
            .get_all(header::TRANSFER_ENCODING)
            .iter()
            .any(|v| v.to_str().is_ok_and(|v| v.to_ascii_lowercase().contains("chunked")));
        let framing = if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
            Framing::Done
        } else if chunked {
            Framing::Chunked(None)
        } else if let Some(length) = headers.get(header::CONTENT_LENGTH) {
            let length = length.to_str().ok().and_then(|l| l.parse().ok()).ok_or_else(|| bad("its length"))?;
            Framing::Length(length)
        } else {
            Framing::UntilClose
        };
        Ok(Self { from, framing })
    }

    /// What has arrived, waiting for the first byte; `None` at the end.
    /// A connection that ends too soon is an error, never an end.
    pub fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        let limit = loop {
            match &mut self.framing {
                Framing::Done | Framing::Length(0) => return Ok(None),
                Framing::Length(left) => break *left,
                Framing::UntilClose => break u64::MAX,
                Framing::Chunked(Some(left)) if *left > 0 => break *left,
                Framing::Chunked(state) => {
                    let mut room = HEAD_MAX;
                    if state.is_some() && !line(&mut self.from, &mut room)?.is_empty() {
                        return Err(bad("a chunk's end"));
                    }
                    let size = line(&mut self.from, &mut room)?;
                    let digits = size.split(';').next().unwrap_or("").trim();
                    let size = u64::from_str_radix(digits, 16).map_err(|_| bad("a chunk's size"))?;
                    if size == 0 {
                        // The trailer.
                        while !line(&mut self.from, &mut room)?.is_empty() {}
                        self.framing = Framing::Done;
                    } else {
                        self.framing = Framing::Chunked(Some(size));
                    }
                }
            }
        };
        let ready = self.from.fill_buf()?;
        let n = ready.len().min(usize::try_from(limit).unwrap_or(usize::MAX));
        if n == 0 {
            if matches!(self.framing, Framing::UntilClose) {
                self.framing = Framing::Done;
                return Ok(None);
            }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the answer was cut off"));
        }
        let bytes = ready[..n].to_vec();
        self.from.consume(n);
        if let Framing::Length(left) | Framing::Chunked(Some(left)) = &mut self.framing {
            *left -= n as u64;
        }
        Ok(Some(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    fn read(wire: &[u8], piece: usize) -> io::Result<(StatusCode, Vec<u8>)> {
        let mut from = BufReader::with_capacity(piece, wire);
        let (status, headers) = read_head(&mut from)?;
        let mut body = Body::new(from, status, &headers)?;
        let mut out = Vec::new();
        while let Some(bytes) = body.next()? {
            assert!(!bytes.is_empty());
            out.extend(bytes);
        }
        assert!(body.next()?.is_none());
        Ok((status, out))
    }

    #[test]
    fn bodies_of_every_framing() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\nt: 1\r\n\r\nrest";
        let length = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 401 No\r\ncontent-length: 5\r\n\r\nhellojunk";
        let close = b"HTTP/1.1 200 OK\r\n\r\nto the end";
        for piece in [1, 2, 7, 4096] {
            assert_eq!(read(chunked, piece).unwrap(), (StatusCode::OK, b"hello world".to_vec()));
            assert_eq!(read(length, piece).unwrap(), (StatusCode::UNAUTHORIZED, b"hello".to_vec()));
            assert_eq!(read(close, piece).unwrap(), (StatusCode::OK, b"to the end".to_vec()));
        }
    }

    #[test]
    fn a_cut_answer_is_an_error() {
        for wire in [
            &b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nhello"[..],
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhel",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
            b"HTTP/1.1 200 OK\r\nx: ",
            b"",
        ] {
            assert!(read(wire, 16).is_err(), "{}", String::from_utf8_lossy(wire));
        }
        let endless = [&b"HTTP/1.1 200 OK\r\nx: "[..], &vec![b'a'; 2 * HEAD_MAX]].concat();
        assert_eq!(read(&endless, 4096).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_request_on_the_wire() {
        let request = http::Request::post("http://10.0.2.2:8080/v1/messages?beta=true")
            .header("x-api-key", "k")
            .header("content-length", "999")
            .body(())
            .unwrap();
        let mut out = Vec::new();
        write_request(&mut out, &request.into_parts().0, b"{}").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "POST /v1/messages?beta=true HTTP/1.1\r\nhost: 10.0.2.2:8080\r\nx-api-key: k\r\n\
             content-length: 2\r\nconnection: close\r\n\r\n{}"
        );
    }
}
