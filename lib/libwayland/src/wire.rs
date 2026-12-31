//! The Wayland wire format, byte-exact.
//!
//! A message is a header of two native-endian 32-bit words — the
//! object id, then `size << 16 | opcode` with `size` counting the
//! header — followed by the arguments, each padded to 4 bytes:
//!
//! | letter | argument | bytes |
//! |---|---|---|
//! | `i` `u` `f` | int, uint, 24.8 fixed | 4 |
//! | `o` `n` | object id, new id (0 = null object) | 4 |
//! | `s` | length with NUL (0 = null string), bytes, NUL, padding | 4 + len padded |
//! | `a` | byte length, bytes, padding | 4 + len padded |
//! | `h` | file descriptor | 0 in-band |
//!
//! The only departure from Linux is `h`: there is no `SCM_RIGHTS`, so a
//! descriptor argument is a **capability** that travels out of band on
//! the kernel channel, in message order (see [`crate::conn`]). The byte
//! stream itself is identical to libwayland's, so a byte-level bridge
//! to a Linux compositor only has to translate the out-of-band part.

use alloc::vec::Vec;
use nomad::caps::Cap;

/// The largest message libwayland accepts by default (header included).
pub const MAX_MESSAGE: usize = 4096;
/// The header size.
pub const HEADER: usize = 8;

/// A 24.8 signed fixed-point number (`wl_fixed_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Fixed(pub i32);

impl Fixed {
    /// From an integer.
    pub const fn from_int(v: i32) -> Self {
        Fixed(v.wrapping_mul(256))
    }
    /// The integer part (rounding toward zero, as `wl_fixed_to_int`).
    pub const fn to_int(self) -> i32 {
        self.0 / 256
    }
    /// From a double (`wl_fixed_from_double`).
    pub fn from_f64(v: f64) -> Self {
        let scaled = v * 256.0;
        // Round half away from zero without libm.
        let r = if scaled >= 0.0 { scaled + 0.5 } else { scaled - 0.5 };
        Fixed(r as i32)
    }
    /// To a double.
    pub fn to_f64(self) -> f64 {
        self.0 as f64 / 256.0
    }
}

/// The type of one argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgType {
    Int,
    Uint,
    Fixed,
    Str,
    Object,
    NewId,
    Array,
    Fd,
}

/// One signature entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArgSpec {
    pub ty: ArgType,
    pub nullable: bool,
}

/// An iterator over a libwayland signature string.
#[derive(Clone)]
pub struct Signature<'a> {
    rest: &'a [u8],
}

impl<'a> Signature<'a> {
    /// Wraps a signature (with or without leading version digits).
    pub fn new(sig: &'a [u8]) -> Self {
        Signature { rest: sig }
    }

    /// The `since` version (1 when unmarked).
    pub fn since(&self) -> u32 {
        let mut v = 0u32;
        for &b in self.rest {
            if !b.is_ascii_digit() {
                break;
            }
            v = v.saturating_mul(10).saturating_add((b - b'0') as u32);
        }
        v.max(1)
    }
}

impl Iterator for Signature<'_> {
    type Item = ArgSpec;

    fn next(&mut self) -> Option<ArgSpec> {
        let mut nullable = false;
        while let Some((&b, tail)) = self.rest.split_first() {
            self.rest = tail;
            let ty = match b {
                b'0'..=b'9' => continue,
                b'?' => {
                    nullable = true;
                    continue;
                }
                b'i' => ArgType::Int,
                b'u' => ArgType::Uint,
                b'f' => ArgType::Fixed,
                b's' => ArgType::Str,
                b'o' => ArgType::Object,
                b'n' => ArgType::NewId,
                b'a' => ArgType::Array,
                b'h' => ArgType::Fd,
                // Unknown letters are skipped, like libwayland's
                // get_next_argument does for anything it does not know.
                _ => continue,
            };
            return Some(ArgSpec { ty, nullable });
        }
        None
    }
}

/// A decoded or to-be-encoded argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    Int(i32),
    Uint(u32),
    Fixed(Fixed),
    /// A string without its NUL; `None` is the null string.
    Str(Option<Vec<u8>>),
    /// An object id; 0 is the null object.
    Object(u32),
    /// A new id. When sending a request, the client library fills it in.
    NewId(u32),
    Array(Vec<u8>),
    /// A descriptor: a capability.
    Fd(Cap),
}

impl Arg {
    /// A non-null string argument.
    pub fn str(s: &str) -> Arg {
        Arg::Str(Some(s.as_bytes().to_vec()))
    }

    /// The type this argument encodes as.
    pub fn ty(&self) -> ArgType {
        match self {
            Arg::Int(_) => ArgType::Int,
            Arg::Uint(_) => ArgType::Uint,
            Arg::Fixed(_) => ArgType::Fixed,
            Arg::Str(_) => ArgType::Str,
            Arg::Object(_) => ArgType::Object,
            Arg::NewId(_) => ArgType::NewId,
            Arg::Array(_) => ArgType::Array,
            Arg::Fd(_) => ArgType::Fd,
        }
    }

    /// Convenience accessors (protocol code knows the signature).
    pub fn as_uint(&self) -> Option<u32> {
        match self {
            Arg::Uint(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i32> {
        match self {
            Arg::Int(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<u32> {
        match self {
            Arg::Object(v) | Arg::NewId(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Arg::Str(Some(b)) => core::str::from_utf8(b).ok(),
            _ => None,
        }
    }
    pub fn as_fd(&self) -> Option<Cap> {
        match self {
            Arg::Fd(c) => Some(*c),
            _ => None,
        }
    }
}

/// Why encoding or decoding failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The arguments do not match the signature.
    SignatureMismatch,
    /// A null value where the signature does not allow it.
    NullNotAllowed,
    /// The message would exceed [`MAX_MESSAGE`].
    TooLarge,
    /// Truncated or inconsistent bytes.
    Malformed,
    /// A string lacks its NUL terminator.
    BadString,
    /// An `h` argument found no capability in the queue.
    MissingFd,
}

const fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

/// The parsed header of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub object: u32,
    pub opcode: u16,
    /// The whole message size, header included.
    pub size: usize,
}

/// Reads a header from the front of `bytes` (`None` if fewer than 8).
pub fn peek_header(bytes: &[u8]) -> Option<Header> {
    if bytes.len() < HEADER {
        return None;
    }
    let object = u32::from_ne_bytes(bytes[0..4].try_into().ok()?);
    let word = u32::from_ne_bytes(bytes[4..8].try_into().ok()?);
    Some(Header {
        object,
        opcode: (word & 0xFFFF) as u16,
        size: (word >> 16) as usize,
    })
}

/// Encodes one message, appending its bytes to `out` and its `h`
/// capabilities to `caps` (in argument order).
///
/// On error nothing is appended.
pub fn encode(
    object: u32,
    opcode: u16,
    signature: &[u8],
    args: &[Arg],
    out: &mut Vec<u8>,
    caps: &mut Vec<Cap>,
) -> Result<(), WireError> {
    let start = out.len();
    let caps_start = caps.len();
    let r = encode_inner(object, opcode, signature, args, out, caps);
    if r.is_err() {
        out.truncate(start);
        caps.truncate(caps_start);
    }
    r
}

fn encode_inner(
    object: u32,
    opcode: u16,
    signature: &[u8],
    args: &[Arg],
    out: &mut Vec<u8>,
    caps: &mut Vec<Cap>,
) -> Result<(), WireError> {
    let start = out.len();
    out.extend_from_slice(&object.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // size/opcode, patched below
    let mut sig = Signature::new(signature);
    for arg in args {
        let spec = sig.next().ok_or(WireError::SignatureMismatch)?;
        if spec.ty != arg.ty() {
            return Err(WireError::SignatureMismatch);
        }
        match arg {
            Arg::Int(v) => out.extend_from_slice(&v.to_ne_bytes()),
            Arg::Uint(v) => out.extend_from_slice(&v.to_ne_bytes()),
            Arg::Fixed(v) => out.extend_from_slice(&v.0.to_ne_bytes()),
            Arg::Object(id) => {
                if *id == 0 && !spec.nullable {
                    return Err(WireError::NullNotAllowed);
                }
                out.extend_from_slice(&id.to_ne_bytes());
            }
            Arg::NewId(id) => {
                if *id == 0 {
                    return Err(WireError::NullNotAllowed);
                }
                out.extend_from_slice(&id.to_ne_bytes());
            }
            Arg::Str(None) => {
                if !spec.nullable {
                    return Err(WireError::NullNotAllowed);
                }
                out.extend_from_slice(&0u32.to_ne_bytes());
            }
            Arg::Str(Some(s)) => {
                if s.contains(&0) {
                    return Err(WireError::BadString);
                }
                let len = s.len() + 1;
                out.extend_from_slice(&(len as u32).to_ne_bytes());
                out.extend_from_slice(s);
                out.resize(out.len() + pad4(len) - s.len(), 0);
            }
            Arg::Array(a) => {
                out.extend_from_slice(&(a.len() as u32).to_ne_bytes());
                out.extend_from_slice(a);
                out.resize(out.len() + pad4(a.len()) - a.len(), 0);
            }
            Arg::Fd(c) => caps.push(*c),
        }
        if out.len() - start > MAX_MESSAGE {
            return Err(WireError::TooLarge);
        }
    }
    if sig.next().is_some() {
        return Err(WireError::SignatureMismatch);
    }
    let size = out.len() - start;
    let word = ((size as u32) << 16) | opcode as u32;
    out[start + 4..start + 8].copy_from_slice(&word.to_ne_bytes());
    Ok(())
}

/// Decodes the arguments of one message body (the bytes after the
/// header). `next_fd` supplies the out-of-band capabilities in order.
pub fn decode(
    signature: &[u8],
    body: &[u8],
    next_fd: &mut dyn FnMut() -> Option<Cap>,
) -> Result<Vec<Arg>, WireError> {
    let mut args = Vec::new();
    let mut p = 0usize;
    let word = |p: usize| -> Result<u32, WireError> {
        body.get(p..p + 4)
            .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or(WireError::Malformed)
    };
    for spec in Signature::new(signature) {
        let arg = match spec.ty {
            ArgType::Fd => Arg::Fd(next_fd().ok_or(WireError::MissingFd)?),
            ArgType::Int => {
                p += 4;
                Arg::Int(word(p - 4)? as i32)
            }
            ArgType::Uint => {
                p += 4;
                Arg::Uint(word(p - 4)?)
            }
            ArgType::Fixed => {
                p += 4;
                Arg::Fixed(Fixed(word(p - 4)? as i32))
            }
            ArgType::Object => {
                let id = word(p)?;
                p += 4;
                if id == 0 && !spec.nullable {
                    return Err(WireError::NullNotAllowed);
                }
                Arg::Object(id)
            }
            ArgType::NewId => {
                let id = word(p)?;
                p += 4;
                if id == 0 {
                    return Err(WireError::NullNotAllowed);
                }
                Arg::NewId(id)
            }
            ArgType::Str => {
                let len = word(p)? as usize;
                p += 4;
                if len == 0 {
                    if !spec.nullable {
                        return Err(WireError::NullNotAllowed);
                    }
                    Arg::Str(None)
                } else {
                    let bytes = body.get(p..p + len).ok_or(WireError::Malformed)?;
                    if bytes[len - 1] != 0 || bytes[..len - 1].contains(&0) {
                        return Err(WireError::BadString);
                    }
                    p += pad4(len);
                    Arg::Str(Some(bytes[..len - 1].to_vec()))
                }
            }
            ArgType::Array => {
                let len = word(p)? as usize;
                p += 4;
                let bytes = body.get(p..p + len).ok_or(WireError::Malformed)?;
                p += pad4(len);
                Arg::Array(bytes.to_vec())
            }
        };
        args.push(arg);
    }
    if p > body.len() {
        return Err(WireError::Malformed);
    }
    if p != body.len() {
        // Trailing bytes: the sender's signature disagrees with ours.
        return Err(WireError::Malformed);
    }
    Ok(args)
}

/// How many `h` arguments a signature carries (zombie objects still
/// have to consume their descriptors).
pub fn fd_count(signature: &[u8]) -> usize {
    Signature::new(signature).filter(|s| s.ty == ArgType::Fd).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn signature_parsing() {
        let s: Vec<_> = Signature::new(b"2?ous").collect();
        assert_eq!(s.len(), 3);
        assert!(s[0].nullable && s[0].ty == ArgType::Object);
        assert!(!s[1].nullable);
        assert_eq!(Signature::new(b"12uu").since(), 12);
        assert_eq!(Signature::new(b"uu").since(), 1);
    }

    #[test]
    fn matches_libwayland_bytes() {
        // wl_registry.global(name=1, interface="wl_compositor", version=4)
        // on object 2, opcode 0 — bytes as libwayland writes them.
        let mut out = Vec::new();
        let mut caps = Vec::new();
        encode(2, 0, b"usu", &[Arg::Uint(1), Arg::str("wl_compositor"), Arg::Uint(4)], &mut out, &mut caps).unwrap();
        let mut want = Vec::new();
        for w in [2u32, (36 << 16), 1, 14] {
            want.extend_from_slice(&w.to_ne_bytes());
        }
        want.extend_from_slice(b"wl_compositor\0\0\0");
        want.extend_from_slice(&4u32.to_ne_bytes());
        assert_eq!(out, want);
        assert!(caps.is_empty());
    }

    #[test]
    fn roundtrip_all_types_with_fd() {
        let args = vec![
            Arg::Int(-5),
            Arg::Uint(7),
            Arg::Fixed(Fixed::from_f64(1.5)),
            Arg::Str(None),
            Arg::Object(0),
            Arg::NewId(9),
            Arg::Array(vec![1, 2, 3, 4, 5]),
            Arg::Fd(Cap::owned(0x0003_0000_0000_0007)),
            Arg::str("abc"),
        ];
        let sig = b"3iuf?s?onahs";
        let mut out = Vec::new();
        let mut caps = Vec::new();
        encode(5, 3, sig, &args, &mut out, &mut caps).unwrap();
        let h = peek_header(&out).unwrap();
        assert_eq!((h.object, h.opcode, h.size), (5, 3, out.len()));
        let mut q = caps.clone().into_iter();
        let back = decode(sig, &out[HEADER..], &mut || q.next()).unwrap();
        assert_eq!(back, args);
        assert_eq!(fd_count(sig), 1);
    }

    #[test]
    fn rejects_bad_input() {
        let mut out = Vec::new();
        let mut caps = Vec::new();
        assert_eq!(encode(1, 0, b"o", &[Arg::Object(0)], &mut out, &mut caps), Err(WireError::NullNotAllowed));
        assert_eq!(encode(1, 0, b"u", &[Arg::Int(0)], &mut out, &mut caps), Err(WireError::SignatureMismatch));
        assert_eq!(encode(1, 0, b"uu", &[Arg::Uint(0)], &mut out, &mut caps), Err(WireError::SignatureMismatch));
        assert_eq!(encode(1, 0, b"a", &[Arg::Array(vec![0; 5000])], &mut out, &mut caps), Err(WireError::TooLarge));
        assert!(out.is_empty());
        // Missing NUL in a string.
        let mut body = Vec::new();
        body.extend_from_slice(&3u32.to_ne_bytes());
        body.extend_from_slice(b"abc\0");
        assert_eq!(decode(b"s", &body, &mut || None), Err(WireError::BadString));
        assert_eq!(decode(b"h", &[], &mut || None), Err(WireError::MissingFd));
        assert_eq!(decode(b"u", &[0, 0], &mut || None), Err(WireError::Malformed));
        assert_eq!(decode(b"u", &[0; 8], &mut || None), Err(WireError::Malformed));
    }

    #[test]
    fn fixed_conversions() {
        assert_eq!(Fixed::from_int(3).to_int(), 3);
        assert_eq!(Fixed::from_f64(-2.25).0, -576);
        assert_eq!(Fixed(-576).to_f64(), -2.25);
    }
}
