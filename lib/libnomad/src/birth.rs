//! Native process launch data in ROLE_ARGV. Legacy argv/envp
//! sections remain readable; a native context is an optional, distinct
//! third section. Of a POSIX fd map a native program takes the pipes, the
//! files and the nothing its standard streams are; a pty there is lost on
//! it: its words go where they go without a map, and it reads nothing.

pub const MAX_BLOB: usize = 64 * 1024;
pub const CONTEXT: &[u8] = b"nomad-context-v1";
/// The working directory: a row of the context, or of a POSIX fd map.
const CWD: &[u8] = b"cwd=";
/// A native standard stream; meaning of Default is determined by its
/// slot (the console, if the program has one). Pipe IDs are not authority.
/// A file comes from a POSIX launcher only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stdio { Default, Null, Pipe(u64), File(OpenFile) }

/// A handle in the program's own session with srv-fs, and the position in
/// the file its launcher was at, or [`SHARED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFile {
    pub handle: u64,
    pub at: u64,
    pub append: bool,
}

/// The position is srv-fs's (`FS_OP_OFD_*`): others move it too.
pub const SHARED: u64 = u64::MAX;

const STREAM_KEYS: [&[u8]; 3] = [b"stdin=", b"stdout=", b"stderr="];

fn stream(bytes: &[u8]) -> Result<Stdio, Error> {
    match bytes {
        b"default" => Ok(Stdio::Default),
        b"null" => Ok(Stdio::Null),
        _ => {
            let hex = bytes.strip_prefix(b"pipe:").ok_or(Error::Invalid)?;
            let s = core::str::from_utf8(hex).map_err(|_| Error::Invalid)?;
            if hex.len() != 16 { return Err(Error::Invalid); }
            let id = u64::from_str_radix(s, 16).map_err(|_| Error::Invalid)?;
            if id == 0 || id > u64::MAX >> 8 { return Err(Error::Invalid); }
            Ok(Stdio::Pipe(id))
        }
    }
}

/// The third section of a program in a terminal of its own, in libposix's
/// words: its three standard descriptors are the console, read-write.
const TERMINAL_MAP: &[u8] = b"map\x000:0:2:0:1:0\x001:0:2:0:1:0\x002:0:2:0:1:0\x00\x00";

/// The first row of an fd map (lib/libposix/src/task.rs).
const MAP: &[u8] = b"map";
/// The planes of an fd map's row that a native stream can be.
const PLANE_FS: u64 = 0;
const PLANE_CONSOLE: u64 = 1;
const PLANE_NULL: u64 = 2;
const PLANE_PIPE: u64 = 5;
/// `O_APPEND` of libposix, in the row's flags.
pub const APPEND: u64 = 0o2000;
/// `FS_KIND_FILE`, the row's kind of a plain file.
const KIND_FILE: u64 = 0;

/// `fd:handle:flags:kind:plane:cursor`, if it is about a standard stream.
fn mapped(row: &[u8]) -> Option<(usize, Stdio)> {
    let mut fields = core::str::from_utf8(row).ok()?.split(':').map(|f| f.parse::<u64>().ok());
    let mut next = || fields.next().flatten();
    let (fd, handle, flags, kind, plane) = (next()?, next()?, next()?, next()?, next()?);
    let stream = match plane {
        PLANE_NULL => Stdio::Null,
        PLANE_PIPE if handle >> 2 != 0 => Stdio::Pipe(handle >> 2),
        PLANE_FS if kind == KIND_FILE => {
            Stdio::File(OpenFile { handle, at: next().unwrap_or(0), append: flags & APPEND != 0 })
        }
        PLANE_CONSOLE => Stdio::Default,
        // Not the user's words instead of what the launcher named.
        _ if fd == 0 => Stdio::Null,
        _ => Stdio::Default,
    };
    (fd < 3).then_some((fd as usize, stream))
}

const FORK_MARK: &[u8] = b"LIBPOSIX_FORK_PID=";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Bounds,
    Invalid,
}

fn map_cwd(map: &[u8]) -> Option<&str> {
    let path = rows(map).skip(1).find_map(|row| row.strip_prefix(CWD))?;
    core::str::from_utf8(path).ok().filter(|path| valid_cwd(path))
}

/// The two legacy rows plus optional native context. Rows include their
/// terminating NUL but not the empty row that terminates the section.
#[derive(Clone, Copy)]
pub struct Birth<'a> {
    argv: &'a [u8],
    env: &'a [u8],
    cwd: Option<&'a str>,
    native: bool,
    stdio: [Stdio; 3],
}

fn section(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut i = 0;
    while i < bytes.len() {
        let n = bytes[i..].iter().position(|b| *b == 0)?;
        if n == 0 {
            return Some((&bytes[..i], &bytes[i + 1..]));
        }
        i += n + 1;
    }
    None
}

fn rows(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split(|b| *b == 0).filter(|r| !r.is_empty())
}

pub fn valid_env(row: &[u8]) -> bool {
    row.iter().position(|b| *b == b'=').is_some_and(|n| n != 0)
        && !row.contains(&0)
        && !row.starts_with(FORK_MARK)
}

pub fn valid_cwd(path: &str) -> bool {
    path.starts_with('/') && path.len() < 4096 && !path.as_bytes().contains(&0)
        && (path == "/" || path[1..].split('/').all(|p| !p.is_empty() && p != "." && p != ".."))
}

impl<'a> Birth<'a> {
    pub fn parse(blob: &'a [u8]) -> Result<Self, Error> {
        if blob.len() > MAX_BLOB {
            return Err(Error::Bounds);
        }
        if blob.is_empty() {
            return Ok(Self { argv: &[], env: &[], cwd: None, native: false, stdio: [Stdio::Default; 3] });
        }
        let (argv, tail) = section(blob).ok_or(Error::Invalid)?;
        // Older launchers conveyed only argv (with a section close).
        let (env, tail) = if tail.is_empty() { (&[][..], &[][..]) }
            else { section(tail).ok_or(Error::Invalid)? };
        let mut cwd = None;
        let mut native = false;
        let mut stdio = [Stdio::Default; 3];
        if tail.starts_with(CONTEXT) && tail.get(CONTEXT.len()) == Some(&0) {
            let (context, rest) = section(tail).ok_or(Error::Invalid)?;
            native = true;
            let mut data = rows(context);
            let _ = data.next();
            let row = data.next().ok_or(Error::Invalid)?;
            let path = core::str::from_utf8(row.strip_prefix(CWD).ok_or(Error::Invalid)?)
                .map_err(|_| Error::Invalid)?;
            if let Some(first) = data.next() {
                for (i, key) in STREAM_KEYS.iter().enumerate() {
                    let row = if i == 0 { first } else { data.next().ok_or(Error::Invalid)? };
                    stdio[i] = stream(row.strip_prefix(*key).ok_or(Error::Invalid)?)?;
                }
            }
            if !valid_cwd(path) || data.next().is_some() || rest.iter().any(|b| *b != 0) {
                return Err(Error::Invalid);
            }
            cwd = Some(path);
        } else if tail.starts_with(MAP) && tail.get(MAP.len()) == Some(&0) {
            let (map, _) = section(tail).ok_or(Error::Invalid)?;
            // A map names all that is open.
            stdio[0] = Stdio::Null;
            for (slot, stream) in rows(map).skip(1).filter_map(mapped) {
                stdio[slot] = stream;
            }
            cwd = map_cwd(map);
        }
        Ok(Self { argv, env, cwd, native, stdio })
    }

    pub fn args(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        rows(self.argv)
    }

    pub fn env(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        rows(self.env).filter(|r| valid_env(r))
    }

    pub fn arg_section(&self) -> &'a [u8] { self.argv }
    pub fn env_section(&self) -> &'a [u8] { self.env }
    /// The launcher's word on the working directory, or `PWD`, which is all
    /// that nsh and the C programs give.
    pub fn cwd(&self) -> &'a str {
        let pwd = || self.env().find_map(|row| row.strip_prefix(b"PWD="))
            .and_then(|path| core::str::from_utf8(path).ok()).filter(|path| valid_cwd(path));
        self.cwd.or_else(pwd).unwrap_or("/")
    }
    pub fn stdio(&self) -> [Stdio; 3] { self.stdio }
    /// The working directory of a native launcher's context record; `None`:
    /// the launcher gave none.
    pub fn context(&self) -> Option<&'a str> { self.cwd.filter(|_| self.native) }
}

/// Encode the native context, retaining the legacy first two sections.
/// Does not allocate. Empty argv rows are unrepresentable by the current
/// conveyor and deliberately rejected rather than silently truncated.
pub fn encode(argv: &[&[u8]], env: &[&[u8]], cwd: &str, out: &mut [u8]) -> Result<usize, Error> {
    encode_with_stdio(argv, env, cwd, [Stdio::Default; 3], out)
}

/// Encode native stream assignments in the optional context, without an
/// fd map. Every Pipe must additionally be passed through srv-exec.
pub fn encode_with_stdio(argv: &[&[u8]], env: &[&[u8]], cwd: &str, stdio: [Stdio; 3], out: &mut [u8]) -> Result<usize, Error> {
    if stdio.iter().any(|s| matches!(s, Stdio::File(_)) || matches!(s, Stdio::Pipe(id) if *id == 0 || *id > u64::MAX >> 8))
        || !valid_cwd(cwd)
    {
        return Err(Error::Invalid);
    }
    let mut n = encode_rows(argv, env, out)?;
    let mut put = |bytes: &[u8]| append(out, &mut n, bytes);
    put(CONTEXT)?; put(&[0])?;
    put(CWD)?; put(cwd.as_bytes())?; put(&[0])?;
    if stdio != [Stdio::Default; 3] {
        for (key, stream) in STREAM_KEYS.iter().zip(stdio) {
            put(key)?;
            match stream {
                Stdio::Default => put(b"default")?,
                Stdio::Null | Stdio::File(_) => put(b"null")?,
                Stdio::Pipe(id) => {
                    put(b"pipe:")?;
                    let mut hex = [0u8; 16];
                    for (i, b) in hex.iter_mut().enumerate() {
                        *b = b"0123456789abcdef"[((id >> ((15 - i) * 4)) & 15) as usize];
                    }
                    put(&hex)?;
                }
            }
            put(&[0])?;
        }
    }
    put(&[0])?;
    Ok(n)
}

/// Encode the launch of a program into a terminal of its own. Its working
/// directory is the `PWD` of `env`.
pub fn encode_for_terminal(argv: &[&[u8]], env: &[&[u8]], out: &mut [u8]) -> Result<usize, Error> {
    let mut n = encode_rows(argv, env, out)?;
    append(out, &mut n, TERMINAL_MAP)?;
    Ok(n)
}

fn append(out: &mut [u8], n: &mut usize, bytes: &[u8]) -> Result<(), Error> {
    let end = n.checked_add(bytes.len()).ok_or(Error::Bounds)?;
    if end > out.len().min(MAX_BLOB) { return Err(Error::Bounds); }
    out[*n..end].copy_from_slice(bytes);
    *n = end;
    Ok(())
}

/// The first two sections.
fn encode_rows(argv: &[&[u8]], env: &[&[u8]], out: &mut [u8]) -> Result<usize, Error> {
    if argv.iter().any(|r| r.is_empty() || r.contains(&0)) || env.iter().any(|r| !valid_env(r)) {
        return Err(Error::Invalid);
    }
    let mut n = 0;
    for rows in [argv, env] {
        for r in rows { append(out, &mut n, r)?; append(out, &mut n, &[0])?; }
        append(out, &mut n, &[0])?;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_round_trip_and_legacy() {
        let mut buf = [0u8; 256];
        let n = encode(&[b"prog", b"arg"], &[b"EMPTY=", b"RAW=\xff"], "/tmp", &mut buf).unwrap();
        let birth = Birth::parse(&buf[..n]).unwrap();
        assert_eq!(birth.cwd(), "/tmp");
        assert_eq!(birth.args().collect::<std::vec::Vec<_>>(), [b"prog".as_slice(), b"arg".as_slice()]);
        assert_eq!(birth.env().collect::<std::vec::Vec<_>>(), [b"EMPTY=".as_slice(), b"RAW=\xff".as_slice()]);
        assert_eq!(Birth::parse(&buf).unwrap().cwd(), "/tmp");
        let old = Birth::parse(b"prog\0\0A=B\0LIBPOSIX_FORK_PID=1\0\0map\0\0").unwrap();
        assert_eq!(old.cwd(), "/");
        assert_eq!(old.env().collect::<std::vec::Vec<_>>(), [b"A=B".as_slice()]);
    }
    #[test]
    fn working_directory_of_a_c_launcher() {
        let cwd = |blob| Birth::parse(blob).unwrap().cwd();
        assert_eq!(cwd(b"prog\0\0A=B\0PWD=/home/user\0\0"), "/home/user");
        assert_eq!(cwd(b"prog\0\0PWD=../user\0\0"), "/");
        // The context record stands over the variable.
        let mut buf = [0u8; 128];
        let n = encode(&[b"prog"], &[b"PWD=/home"], "/tmp", &mut buf).unwrap();
        assert_eq!(cwd(&buf[..n]), "/tmp");
    }
    #[test]
    fn a_program_in_a_terminal() {
        let mut buf = [0u8; 128];
        let n = encode_for_terminal(&[b"jove", b"a"], &[b"PWD=/home"], &mut buf).unwrap();
        // The words of the shell (bin/nsh/src/main.c, birth_blob).
        assert_eq!(&buf[..n], b"jove\0a\0\0PWD=/home\0\0map\x000:0:2:0:1:0\x001:0:2:0:1:0\x002:0:2:0:1:0\0\0");
        assert_eq!(Birth::parse(&buf[..n]).unwrap().cwd(), "/home");
        assert_eq!(encode_for_terminal(&[b"jove"], &[], &mut buf[..20]), Err(Error::Bounds));
    }
    #[test]
    fn stdio_round_trip() {
        let mut out = [0u8; 256];
        let streams = [Stdio::Null, Stdio::Pipe(12), Stdio::Pipe(12)];
        let n = encode_with_stdio(&[b"prog"], &[], "/", streams, &mut out).unwrap();
        assert_eq!(Birth::parse(&out[..n]).unwrap().stdio(), streams);
        assert!(Birth::parse(b"x\0\0\0nomad-context-v1\0cwd=/\0stdin=pipe:bad\0\0").is_err());
        assert_eq!(encode_with_stdio(&[b"prog"], &[], "/", [Stdio::Pipe(0); 3], &mut out), Err(Error::Invalid));
    }
    #[test]
    fn streams_of_a_posix_launcher() {
        // As nsh and libposix write them: a console, two pipe ends, a file.
        let blob = b"p\0\0\0map\x000:0:2:0:1:0\x001:30:1:0:5:0\x002:0:2:3:2:0\x003:9:0:0:0:7\0\0";
        assert_eq!(Birth::parse(blob).unwrap().stdio(), [Stdio::Default, Stdio::Pipe(7), Stdio::Null]);
        // One file on two streams, at the end and at byte 7; a directory, a
        // pty and what is closed are nothing to read.
        let log = Stdio::File(OpenFile { handle: 9, at: 7, append: true });
        let blob = b"p\0\0\0map\x000:3:0:0:0:0\x001:9:1025:0:0:7\x002:9:1025:0:0:7\0\0";
        let input = Stdio::File(OpenFile { handle: 3, at: 0, append: false });
        assert_eq!(Birth::parse(blob).unwrap().stdio(), [input, log, log]);
        // The place in the first file is srv-fs's; the launcher's own word
        // on the directory goes before `PWD`.
        let blob = b"p\0\0PWD=/old\0\0map\0cwd=/home/a\x000:3:0:0:0:18446744073709551615\0\0";
        let birth = Birth::parse(blob).unwrap();
        assert_eq!(birth.stdio()[0], Stdio::File(OpenFile { handle: 3, at: SHARED, append: false }));
        assert_eq!((birth.cwd(), birth.context()), ("/home/a", None));
        for row in [&b"0:3:0:1:0:0"[..], b"0:12:2:2:9:0", b"junk", b"0:3:0:0"] {
            let blob = [b"p\0\0\0map\0", row, b"\0\0"].concat();
            assert_eq!(Birth::parse(&blob).unwrap().stdio(), [Stdio::Null, Stdio::Default, Stdio::Default]);
        }
        let mut out = [0; 64];
        assert_eq!(encode_with_stdio(&[b"p"], &[], "/", [log; 3], &mut out), Err(Error::Invalid));
    }
    #[test]
    fn malformed_context_and_bounds() {
        let mut out = [0u8; 12];
        assert_eq!(encode(&[b"x"], &[], "/tmp", &mut out), Err(Error::Bounds));
        assert_eq!(encode(&[], &[], "/tmp/..", &mut out), Err(Error::Invalid));
        assert_eq!(encode(&[b""], &[], "/", &mut out), Err(Error::Invalid));
        assert!(Birth::parse(b"x\0\0\0nomad-context-v1\0cwd=relative\0\0").is_err());
        assert!(Birth::parse(b"x\0\0\0nomad-context-v1\0cwd=/tmp\0\0junk").is_err());
        assert!(Birth::parse(b"x\0\0\0nomad-context-v1\0cwd=/tmp").is_err());
    }
}
