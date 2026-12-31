//! The app manifest — the sidecar's text half, parsed fail-closed.
//!
//! The grammar is a **fixed shape**, far tighter than the dev plane's
//! XML subset: one root, two child types, five attribute names total.
//! The parser *is* the whitelist — every byte outside the grammar's
//! alphabet refuses, so the XML attack surface (DOCTYPE, entities,
//! character references, CDATA) is unreachable by construction, not
//! by filtering. The signature's digest covers the manifest bytes
//! (see [`policy`]): integrity is the cryptography's job, the parser
//! only refuses what it cannot name.
//!
//! ```xml
//! <?xml version="1.0"?>
//! <app name="hello">
//!   <grant service="fs"/>
//!   <grant service="timer"/>
//!   <lib name="libpng" pin="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"/>
//! </app>
//! ```
//!
//! * `app` (root, exactly one): `name` — `[a-z0-9._-]{1,31}`,
//!   required, unique keys refused (no duplicate attributes). Then, in
//!   this order, `fs-root="posix"` and `memory="N"`, both optional: N is
//!   the most memory the app may be given, MiB, decimal
//!   1..=[`MEMORY_MAX`]. Absent: 64. It gets half of what its launcher
//!   has left at the very most ([`crate::image::share`]);
//! * `grant` (0..=8): `service` — one word of the closed dictionary
//!   (`fs`/`net`/`timer`, [`permabi`]'s `service_slot`/`service_right`
//!   the spelling's meaning); duplicates refuse (a doubled grant is a
//!   lie about the app's shape). The `fs` grant alone may carry
//!   `handles="N"` after `service`: the app's FS handle quota, decimal
//!   1..=[`HANDLES_MAX`] without leading zeros (srv-fs cuts it to the
//!   launcher's own; libposix's `RLIMIT_NOFILE` follows it). Absent:
//!   the launcher's quota. Last in the `fs` grant may stand
//!   `history="read"` (the app sees old states of files and what was
//!   removed) or `history="purge"` (it may destroy them as well). An app
//!   gets no more of this than its launcher has. Absent: nothing of it;
//! * `lib` (0..=16): `name` — the same name shape as the root's, then
//!   `pin` — exactly 64 lowercase hex digits, **the content address**
//!   (the SHA-256 the linker verifies the shared object against at
//!   `/lib/<name>`). Attribute order is
//!   fixed: `name`, then `pin`. Duplicate names refuse (a doubled
//!   lib ref is a lie; the same pin under two names is aliased data,
//!   legal). **Enforced**: `srv-exec` verifies declared `DT_NEEDED`
//!   against this list and bakes `ROLE_LIB_PINS` into the child; the
//!   in-process loader (`libshared`) resolves `DT_NEEDED` under
//!   `/lib/<soname>` and checks the object's SHA-256 against the pin.
//! * `plugin` (0..=[`PLUGIN_DIRS_MAX`]): `dir` — an absolute directory
//!   in the app's FS view (`[a-z0-9._-]` components, no `.`/`..`, no
//!   trailing `/`, at most 63 bytes) whose shared objects the app may
//!   `dlopen` without a pin. `DT_NEEDED` never resolves there. Doubled
//!   dirs refuse.
//! * the optional prolog is exactly `<?xml version="1.0"?>`; every
//!   other `<?`/`<!` construct rejects; single quotes reject; stray
//!   text rejects; trailing bytes after the root's close reject.
//!
//! The sidecar's split: the **last 64 bytes are the signature**, the
//! rest is the manifest text (NUL padding between them tolerated —
//! the signer writes text, then pad, then the tail; the digest covers
//! the NUL-trimmed text).

extern crate alloc;

use permabi::SIG_BYTES;

/// The `name` attribute's length budget.
pub const NAME_MAX: usize = 31;
// No GRANTS_MAX / LIBS_MAX (2026-12-08; they were 8 and 16): a grant
// is a dictionary bit and a doubled one refuses, so the dictionary is
// the bound; libs are bounded by the one-page sidecar itself.
/// The largest `handles` word a manifest may write (srv-fs's own
/// per-session ceiling).
pub const HANDLES_MAX: u32 = 65_536;
/// The largest `memory` word: 1 TiB, in MiB.
pub const MEMORY_MAX: u32 = 1 << 20;
/// The content address's byte width (SHA-256).
pub const PIN_BYTES: usize = 32;
/// The content address's text width (lowercase hex).
pub const PIN_TEXT: usize = PIN_BYTES * 2;
/// How many plugin directories one manifest may name.
pub const PLUGIN_DIRS_MAX: usize = 8;

/// One `<plugin dir="…"/>`: a directory the app may `dlopen` from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginDir {
    pub path: [u8; libshared::entry::PLUGIN_DIR_MAX],
    pub len: usize,
}

impl PluginDir {
    pub fn path(&self) -> &[u8] {
        &self.path[..self.len]
    }
}

/// One declared library: the human name and the content address
/// (the pin). Resolved at `/lib/<name>`; `srv-exec` checks direct
/// `DT_NEEDED` and `libshared` verifies the loaded bytes against the pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LibPin {
    pub name: [u8; NAME_MAX],
    pub name_len: usize,
    /// The SHA-256 the shared object's bytes must hash to.
    pub pin: [u8; PIN_BYTES],
}

impl LibPin {
    /// The name as bytes (the parse already validated the charset).
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }
}

/// One parsed manifest: the app's name, its declared services (the
/// dictionary's mask — the grant order is the dictionary's, not the
/// file's) and its declared libraries (the manifest's own order —
/// the linker's resolution order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub name: [u8; NAME_MAX],
    pub name_len: usize,
    /// The declared services (`permabi::RIGHT_*` bits).
    pub rights: u64,
    /// The declared libraries (the manifest's own order).
    pub libs: alloc::vec::Vec<LibPin>,
    pub lib_count: usize,
    /// The `fs` grant's `handles` word (`0`: absent — the launcher's
    /// quota).
    pub fs_handles: u32,
    /// The `fs` grant's right over old states ([`fs::FS_CLONE_HISTORY`],
    /// [`fs::FS_CLONE_PURGE`]) or 0.
    pub fs_history: u64,
    /// Launch with the POSIX filesystem view.
    pub posix_root: bool,
    /// The `memory` word, MiB (`0`: absent).
    pub memory: u32,
    /// The directories the app may `dlopen` from without pins.
    pub plugin_dirs: alloc::vec::Vec<PluginDir>,
}

impl Manifest {
    /// The name as bytes (the parse already validated the charset).
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    /// What the app's file session is asked to be (`fs::FS_CLONE_*`).
    pub fn fs_flags(&self) -> u64 {
        self.fs_history | if self.posix_root { fs::FS_CLONE_POSIX } else { 0 }
    }

    /// The declared services in dictionary order (`fs`, `net`,
    /// `timer`) — the birthright's grant order.
    pub fn services(&self) -> [Option<&'static str>; permabi::SERVICE_COUNT] {
        let mut out = [None; permabi::SERVICE_COUNT];
        let mut at = 0;
        for (word, bit) in [
            (permabi::SERVICE_FS, permabi::RIGHT_FS),
            (permabi::SERVICE_NET, permabi::RIGHT_NET),
            (permabi::SERVICE_TIMER, permabi::RIGHT_TIMER),
            (permabi::SERVICE_AUTH, permabi::RIGHT_AUTH),
            (permabi::SERVICE_MEDIA, permabi::RIGHT_MEDIA),
            (permabi::SERVICE_DEVICES, permabi::RIGHT_DEVICES),
            (permabi::SERVICE_WAYLAND, permabi::RIGHT_WAYLAND),
            (permabi::SERVICE_PKG, permabi::RIGHT_PKG),
            (permabi::SERVICE_INSTALL, permabi::RIGHT_INSTALL),
            (permabi::SERVICE_NETCONF, permabi::RIGHT_NETCONF),
            (permabi::SERVICE_ACCOUNTS, permabi::RIGHT_ACCOUNTS),
            (permabi::SERVICE_AUDIO, permabi::RIGHT_AUDIO),
        ] {
            if self.rights & bit != 0 {
                out[at] = Some(word);
                at += 1;
            }
        }
        out
    }
}

/// Why a parse refused — every message names the construct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

/// The split's refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitError {
    /// The sidecar is shorter than the signature tail alone.
    TooShort,
    /// The manifest text half is empty (or nothing but padding).
    Empty,
}

/// Splits one sidecar page into the manifest text and the 64-byte
/// signature tail. The text is NUL-trimmed (the signer pads); the
/// tail is the last `SIG_BYTES` bytes, verbatim.
pub fn split(page: &[u8]) -> Result<(&[u8], &[u8]), SplitError> {
    if page.len() < SIG_BYTES {
        return Err(SplitError::TooShort);
    }
    let cut = page.len() - SIG_BYTES;
    let (text, sig) = page.split_at(cut);
    let text = trim_nul(text);
    if text.is_empty() {
        return Err(SplitError::Empty);
    }
    Ok((text, sig))
}

/// The NUL-trimmed span (the padding between the text and the tail).
fn trim_nul(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    &bytes[..end]
}

// ---------------------------------------------------------------------------
// The parser — a byte-level walk over the fixed shape
// ---------------------------------------------------------------------------

/// Whether `b` is a name character (`[a-z0-9._-]`).
const fn name_byte(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')
}

/// Whether `b` is insignificant whitespace between tokens.
const fn ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// The exact prolog the grammar permits.
const PROLOG: &[u8] = b"<?xml version=\"1.0\"?>";

/// Parses the manifest text (the sidecar's first half, already
/// NUL-trimmed by [`split`]).
pub fn parse(text: &[u8]) -> Result<Manifest, ParseError> {
    let mut rest = text;
    // The optional prolog — exactly this byte string.
    if rest.starts_with(PROLOG) {
        rest = &rest[PROLOG.len()..];
    }
    let mut name = [0u8; NAME_MAX];
    let mut rights = 0u64;
    let mut libs = alloc::vec::Vec::new();
    let mut lib_count = 0usize;
    let mut fs_handles = 0u32;
    let mut fs_history = 0u64;
    let mut plugin_dirs = alloc::vec::Vec::new();

    // The root's open tag: `<app name="…">`.
    rest = skip_ws(rest);
    rest = tag_open(rest, b"app")?;
    let (value, after) = attr(rest, b"name")?;
    if value.is_empty() || value.len() > NAME_MAX || !value.iter().all(|&b| name_byte(b)) {
        return Err(ParseError("app: the name's shape refuses"));
    }
    name[..value.len()].copy_from_slice(value);
    let name_len = value.len();
    let spaced = skip_ws(after);
    let (posix_root, after) = if spaced.len() < after.len() && spaced.starts_with(b"fs-root") {
        let (root, tail) = attr(spaced, b"fs-root")?;
        if root != b"posix" {
            return Err(ParseError("app: fs-root must be posix"));
        }
        (true, tail)
    } else {
        (false, after)
    };
    let spaced = skip_ws(after);
    let (memory, after) = if spaced.len() < after.len() && spaced.starts_with(b"memory") {
        let (value, tail) = attr(spaced, b"memory")?;
        let word = count_word(value, MEMORY_MAX).ok_or(ParseError("app: memory is MiB, 1..=1048576"))?;
        (word, tail)
    } else {
        (0, after)
    };
    rest = close_tag(after)?;

    // The children: `<grant service="…"/>` and `<lib name pin/>`
    // until `</app>` — the order is free, the shapes are not.
    loop {
        rest = skip_ws(rest);
        if let Some(after) = rest.strip_prefix(b"</app>") {
            rest = after;
            break;
        }
        if rest.starts_with(b"<lib") && lib_boundary(rest) {
            rest = parse_lib(rest, &mut libs, &mut lib_count)?;
            continue;
        }
        if rest.starts_with(b"<plugin") && matches!(rest.get(7), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            rest = parse_plugin(rest, &mut plugin_dirs)?;
            continue;
        }
        rest = tag_open(rest, b"grant")?;
        let (word, after) = attr(rest, b"service")?;
        let bit = permabi::service_right(word_as_str(word)?)
            .ok_or(ParseError("grant: not a word of the dictionary"))?;
        if rights & bit != 0 {
            return Err(ParseError("grant: a doubled grant refuses"));
        }
        rights |= bit;
        let mut after = after;
        let spaced = skip_ws(after);
        if spaced.len() < after.len() && spaced.starts_with(b"handles") {
            if bit != permabi::RIGHT_FS {
                return Err(ParseError("grant: handles belongs to the fs grant"));
            }
            let (value, tail) = attr(spaced, b"handles")?;
            fs_handles = count_word(value, HANDLES_MAX).ok_or(ParseError("grant: handles is a count 1..=65536"))?;
            after = tail;
        }
        let spaced = skip_ws(after);
        if spaced.len() < after.len() && spaced.starts_with(b"history") {
            if bit != permabi::RIGHT_FS {
                return Err(ParseError("grant: history belongs to the fs grant"));
            }
            let (value, tail) = attr(spaced, b"history")?;
            fs_history = match value {
                b"read" => fs::FS_CLONE_HISTORY,
                b"purge" => fs::FS_CLONE_PURGE,
                _ => return Err(ParseError("grant: history is read or purge")),
            };
            after = tail;
        }
        rest = self_close(after)?;
    }

    // Nothing but whitespace may follow the root.
    rest = skip_ws(rest);
    if !rest.is_empty() {
        return Err(ParseError("trailing bytes after the root"));
    }
    if name_len == 0 {
        return Err(ParseError("app: the name is required"));
    }
    if posix_root && rights & permabi::RIGHT_FS == 0 {
        return Err(ParseError("app: fs-root requires the fs grant"));
    }
    if !plugin_dirs.is_empty() && rights & permabi::RIGHT_FS == 0 {
        return Err(ParseError("plugin: requires the fs grant"));
    }
    Ok(Manifest { name, name_len, rights, libs, lib_count, fs_handles, fs_history, posix_root, memory, plugin_dirs })
}

/// Parses one `<plugin dir="…"/>`.
fn parse_plugin<'a>(
    bytes: &'a [u8],
    dirs: &mut alloc::vec::Vec<PluginDir>,
) -> Result<&'a [u8], ParseError> {
    let rest = tag_open(bytes, b"plugin")?;
    let (dir, after) = attr(rest, b"dir")?;
    if !libshared::entry::valid_plugin_dir(dir) {
        return Err(ParseError("plugin: the dir's shape refuses"));
    }
    if dirs.iter().any(|d| d.path() == dir) {
        return Err(ParseError("plugin: a doubled dir refuses"));
    }
    if dirs.len() == PLUGIN_DIRS_MAX {
        return Err(ParseError("plugin: too many dirs"));
    }
    let mut slot = PluginDir { path: [0; libshared::entry::PLUGIN_DIR_MAX], len: dir.len() };
    slot.path[..dir.len()].copy_from_slice(dir);
    dirs.push(slot);
    self_close(after)
}

/// A count: decimal, no sign, no leading zero, 1..=`max`.
fn count_word(value: &[u8], max: u32) -> Option<u32> {
    if value.is_empty() || value.len() > 9 || value[0] == b'0' || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = value.iter().fold(0u32, |n, &d| n * 10 + u32::from(d - b'0'));
    (n <= max).then_some(n)
}

/// Whether `<lib` opens the lib element (the tag name must end at a
/// boundary — `<library` is not `<lib`).
fn lib_boundary(bytes: &[u8]) -> bool {
    matches!(bytes.get(4), Some(&b' ') | Some(&b'\t') | Some(&b'\r') | Some(&b'\n'))
}

/// Parses one `<lib name="…" pin="…"/>` into the table. The shape
/// discipline is the root's; the pin is the content address —
/// exactly [`PIN_TEXT`] lowercase hex digits, decoded to bytes.
fn parse_lib<'a>(
    bytes: &'a [u8],
    libs: &mut alloc::vec::Vec<LibPin>,
    lib_count: &mut usize,
) -> Result<&'a [u8], ParseError> {
    let rest = tag_open(bytes, b"lib")?;
    let (name, after) = attr(rest, b"name")?;
    if name.is_empty() || name.len() > NAME_MAX || !name.iter().all(|&b| name_byte(b)) {
        return Err(ParseError("lib: the name's shape refuses"));
    }
    // A doubled lib name is a lie about the app's shape.
    let known = libs[..*lib_count]
        .iter()
        .any(|l| l.name_len == name.len() && l.name[..l.name_len] == *name);
    if known {
        return Err(ParseError("lib: a doubled lib refuses"));
    }
    let (pin, after) = attr(skip_ws(after), b"pin")?;
    if pin.len() != PIN_TEXT || !pin.iter().all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ParseError("lib: the pin's shape refuses"));
    }
    let mut decoded = [0u8; PIN_BYTES];
    for (at, pair) in pin.chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
        decoded[at] = hi << 4 | lo;
    }
    let mut slot = LibPin { name: [0u8; NAME_MAX], name_len: name.len(), pin: decoded };
    slot.name[..name.len()].copy_from_slice(name);
    libs.push(slot);
    *lib_count += 1;
    self_close(after)
}

/// The `word` attribute value as a `&str` (the dictionary's words are
/// ASCII; a non-ASCII value is simply not a word of it).
fn word_as_str(word: &[u8]) -> Result<&str, ParseError> {
    core::str::from_utf8(word).map_err(|_| ParseError("grant: not a word of the dictionary"))
}

fn skip_ws(bytes: &[u8]) -> &[u8] {
    let mut at = 0;
    while at < bytes.len() && ws(bytes[at]) {
        at += 1;
    }
    &bytes[at..]
}

/// `<tag` — the open tag's head (the caller checked it starts with
/// `<`; every `<!`/`<?` construct here is the rejection point).
fn tag_open<'a>(bytes: &'a [u8], tag: &[u8]) -> Result<&'a [u8], ParseError> {
    let rest = bytes
        .strip_prefix(b"<")
        .ok_or(ParseError("unterminated document"))?;
    if matches!(rest.first(), Some(&b'!') | Some(&b'?')) {
        return Err(ParseError("declaration construct rejected"));
    }
    let rest = rest.strip_prefix(tag).ok_or(ParseError("unknown element"))?;
    // The tag name must end at a boundary (whitespace or the
    // attribute) — `<application` is not `<app`.
    match rest.first() {
        Some(&b' ') | Some(&b'\t') | Some(&b'\r') | Some(&b'\n') => Ok(skip_ws(rest)),
        _ => Err(ParseError("unknown element")),
    }
}

/// `key="value"` — exactly one attribute, double-quoted, `&` refused
/// (the grammar's values never need escaping).
fn attr<'a>(bytes: &'a [u8], key: &[u8]) -> Result<(&'a [u8], &'a [u8]), ParseError> {
    let rest = bytes.strip_prefix(key).ok_or(ParseError("missing attribute"))?;
    let rest = rest.strip_prefix(b"=\"").ok_or(ParseError("attributes are double-quoted"))?;
    let end = rest.iter().position(|&b| b == b'"').ok_or(ParseError("unterminated attribute"))?;
    let value = &rest[..end];
    if value.contains(&b'&') {
        return Err(ParseError("character references rejected"));
    }
    Ok((value, &rest[end + 1..]))
}

/// `>` — the open tag's end (a `/>` here is a childless root, which
/// the app grammar refuses: the grants are the point).
fn close_tag(bytes: &[u8]) -> Result<&[u8], ParseError> {
    bytes.strip_prefix(b">").ok_or(ParseError("unterminated tag"))
}

/// `/>` — the grant's self-close.
fn self_close(bytes: &[u8]) -> Result<&[u8], ParseError> {
    let rest = skip_ws(bytes);
    rest.strip_prefix(b"/>").ok_or(ParseError("unterminated tag"))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use permabi::MANIFEST_MAX;
    use std::format;
    use std::vec::Vec;

    const HELLO: &[u8] = b"<?xml version=\"1.0\"?>\n<app name=\"hello\">\n  <grant service=\"fs\"/>\n  <grant service=\"timer\"/>\n</app>\n";

    #[test]
    fn the_reference_manifest_parses() {
        let m = parse(HELLO).unwrap();
        assert_eq!(m.name(), b"hello");
        assert_eq!(m.rights, permabi::RIGHT_FS | permabi::RIGHT_TIMER);
        assert!(m.services().into_iter().flatten().eq([permabi::SERVICE_FS, permabi::SERVICE_TIMER]));
        // No lib refs: the empty library set is the legal default.
        assert_eq!(m.lib_count, 0);
    }

    const PIN_A: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn the_memory_word_parses_and_refuses_its_bad_shapes() {
        let memory = |attrs: &str| {
            parse(format!("<app name=\"a\"{attrs}><grant service=\"fs\"/></app>").as_bytes()).map(|m| (m.memory, m.posix_root))
        };
        assert_eq!(memory(""), Ok((0, false)));
        assert_eq!(memory(" memory=\"1024\""), Ok((1024, false)));
        assert_eq!(memory(" fs-root=\"posix\" memory=\"1048576\""), Ok((MEMORY_MAX, true)));
        for bad in [
            " memory=\"0\"", " memory=\"01\"", " memory=\"\"", " memory=\"-1\"", " memory=\"1048577\"",
            " memory=\"99999999999\"", " memory=\"8\" memory=\"8\"", " memory=\"8\" fs-root=\"posix\"", "memory=\"8\"",
        ] {
            assert!(memory(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn plugin_dirs_parse_and_refuse_their_bad_shapes() {
        let doc = b"<app name=\"host\" fs-root=\"posix\"><grant service=\"fs\"/><plugin dir=\"/lib/plug\"/><plugin dir=\"/opt/x\"/></app>";
        let m = parse(doc).unwrap();
        assert_eq!(m.plugin_dirs.len(), 2);
        assert_eq!(m.plugin_dirs[0].path(), b"/lib/plug");
        assert_eq!(m.plugin_dirs[1].path(), b"/opt/x");
        for bad in [
            &b"<app name=\"h\"><grant service=\"fs\"/><plugin dir=\"lib\"/></app>"[..],
            b"<app name=\"h\"><grant service=\"fs\"/><plugin dir=\"/a/../b\"/></app>",
            b"<app name=\"h\"><grant service=\"fs\"/><plugin dir=\"/a\"/><plugin dir=\"/a\"/></app>",
            b"<app name=\"h\"><plugin dir=\"/a\"/></app>",
            b"<app name=\"h\"><grant service=\"fs\"/><plugins dir=\"/a\"/></app>",
        ] {
            assert!(parse(bad).is_err(), "{}", core::str::from_utf8(bad).unwrap());
        }
    }

    #[test]
    fn the_lib_refs_parse_with_their_pins() {
        let doc = b"<?xml version=\"1.0\"?>\n<app name=\"editor\">\n  <lib name=\"libcrt\" pin=\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"/>\n  <grant service=\"fs\"/>\n  <lib name=\"libpng\" pin=\"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\"/>\n</app>\n";
        let m = parse(doc).unwrap();
        assert_eq!(m.lib_count, 2, "grants and libs interleave freely");
        assert_eq!(m.libs[0].name(), b"libcrt");
        // The pin decodes to the bytes (the FIPS empty-string SHA-256
        // — the same vector the linker's own digest test pins).
        assert_eq!(
            m.libs[0].pin,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99,
                0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95,
                0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
            ]
        );
        assert_eq!(m.libs[1].name(), b"libpng");
        assert_eq!(m.libs[1].pin[0], 0x01);
        assert_eq!(m.libs[1].pin[PIN_BYTES - 1], 0x20);
    }

    #[test]
    fn the_posix_root_requires_a_filesystem_grant() {
        let scoped = br#"<app name="hello" fs-root="posix"><grant service="fs"/></app>"#;
        assert!(parse(scoped).unwrap().posix_root);
        assert!(parse(br#"<app name="hello" fs-root="posix"><grant service="timer"/></app>"#).is_err());
        assert!(parse(br#"<app name="hello" fs-root="/home"><grant service="fs"/></app>"#).is_err());
    }

    #[test]
    fn the_fs_grant_carries_a_handle_quota() {
        let m = parse(b"<app name=\"a\"><grant service=\"fs\" handles=\"256\"/><grant service=\"timer\"/></app>").unwrap();
        assert_eq!(m.fs_handles, 256);
        assert_eq!(parse(b"<app name=\"a\"><grant service=\"fs\"/></app>").unwrap().fs_handles, 0);
        assert_eq!(parse(b"<app name=\"a\"><grant service=\"fs\" handles=\"65536\" /></app>").unwrap().fs_handles, 65536);
        for bad in [
            &b"<app name=\"a\"><grant service=\"timer\" handles=\"8\"/></app>"[..],
            b"<app name=\"a\"><grant service=\"fs\" handles=\"0\"/></app>",
            b"<app name=\"a\"><grant service=\"fs\" handles=\"010\"/></app>",
            b"<app name=\"a\"><grant service=\"fs\" handles=\"65537\"/></app>",
            b"<app name=\"a\"><grant service=\"fs\" handles=\"-1\"/></app>",
            b"<app name=\"a\"><grant service=\"fs\" handles=\"\"/></app>",
            b"<app name=\"a\"><grant service=\"fs\"handles=\"8\"/></app>",
            b"<app name=\"a\"><grant service=\"fs\" handles=\"8\" handles=\"9\"/></app>",
        ] {
            assert!(parse(bad).is_err(), "{}", core::str::from_utf8(bad).unwrap());
        }
    }

    #[test]
    fn the_fs_grant_says_how_far_back_the_app_sees() {
        let flags = |app: &str, grant: &str| parse(format!("<app name=\"a\"{app}><grant {grant}/></app>").as_bytes()).map(|m| m.fs_flags());
        let (look, purge, posix) = (fs::FS_CLONE_HISTORY, fs::FS_CLONE_PURGE, fs::FS_CLONE_POSIX);
        for (app, grant, want) in [
            ("", r#"service="fs""#, 0),
            ("", r#"service="fs" history="read""#, look),
            ("", r#"service="fs" history="purge""#, purge),
            ("", r#"service="fs" handles="8" history="read""#, look),
            (r#" fs-root="posix""#, r#"service="fs""#, posix),
            (r#" fs-root="posix""#, r#"service="fs" history="purge""#, posix | purge),
        ] {
            assert_eq!(flags(app, grant), Ok(want), "{app} {grant}");
        }
        for bad in [
            r#"service="timer" history="read""#,
            r#"service="fs" history="""#,
            r#"service="fs" history="all""#,
            r#"service="fs" history="Purge""#,
            r#"service="fs"history="read""#,
            r#"service="fs" history="read" history="purge""#,
            r#"service="fs" history="read" handles="8""#,
        ] {
            assert!(flags("", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_lib_shapes_that_refuse() {
        let pin = PIN_A;
        let lib = |name: &str, pin_attr: &str| {
            let mut doc = Vec::from(&b"<app name=\"a\">"[..]);
            doc.extend_from_slice(format!("<lib name=\"{name}\" pin=\"{pin_attr}\"/>").as_bytes());
            doc.extend_from_slice(b"</app>");
            doc
        };
        // A doubled lib name; a short / long / uppercase / non-hex
        // pin; a missing pin; an unknown attribute; `<library` is not
        // `<lib`.
        let doubled = Vec::from(
            format!(
                "<app name=\"a\"><lib name=\"x\" pin=\"{pin}\"/><lib name=\"x\" pin=\"{pin}\"/></app>"
            )
            .as_bytes(),
        );
        assert!(parse(&doubled).is_err());
        assert!(parse(&lib("x", "abcd")).is_err(), "a short pin refuses");
        let long = format!("{pin}0");
        assert!(parse(&lib("x", &long)).is_err(), "a long pin refuses");
        let upper = pin.to_uppercase();
        assert!(parse(&lib("x", &upper)).is_err(), "uppercase hex refuses");
        assert!(parse(&lib("x", &"g".repeat(64))).is_err(), "non-hex refuses");
        assert!(parse(b"<app name=\"a\"><lib name=\"x\"/></app>").is_err());
        assert!(
            parse(b"<app name=\"a\"><lib pin=\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"/></app>")
                .is_err()
        );
        assert!(parse(b"<app name=\"a\"><lib name=\"x\" extra=\"y\"/></app>").is_err());
        assert!(parse(b"<app name=\"a\"><library name=\"x\"/></app>").is_err());
        // A bad lib name shape (the root's rules apply).
        assert!(parse(&lib("Big-X", pin)).is_err());
    }

    #[test]
    fn many_libs_parse_with_no_fixed_budget() {
        let pin = PIN_A;
        let mut doc = Vec::from(&b"<app name=\"a\">"[..]);
        for i in 0..40 {
            doc.extend_from_slice(format!("<lib name=\"lib{i}\" pin=\"{pin}\"/>").as_bytes());
        }
        doc.extend_from_slice(b"</app>");
        assert_eq!(parse(&doc).unwrap().lib_count, 40);
    }

    #[test]
    fn the_same_pin_under_two_names_is_legal() {
        let pin = PIN_A;
        let doc = format!(
            "<app name=\"a\"><lib name=\"x\" pin=\"{pin}\"/><lib name=\"y\" pin=\"{pin}\"/></app>"
        );
        let m = parse(doc.as_bytes()).unwrap();
        assert_eq!(m.lib_count, 2, "aliased content is data, not a lie");
    }

    #[test]
    fn the_prolog_is_optional_and_every_other_construct_rejects() {
        let bare = &HELLO[PROLOG.len()..];
        assert!(parse(bare).is_ok(), "the prolog is optional");
        for bad in [
            &b"<!DOCTYPE app [<!ENTITY x \"y\">]><app name=\"a\"/>"[..],
            b"<?xml-stylesheet href=\"x\"?><app name=\"a\">",
            b"<app name='a'>",
            b"<app name=\"a\"><grant service=\"fs\"&gt;/></app>",
        ] {
            assert!(parse(bad).is_err(), "the construct must reject: {bad:?}");
        }
    }

    #[test]
    fn the_shapes_that_refuse() {
        // No name / a bad name charset / a too-long name.
        assert!(parse(b"<app name=\"\"><grant service=\"fs\"/></app>").is_err());
        assert!(parse(b"<app name=\"Hello World\"><grant service=\"fs\"/></app>").is_err());
        let long = [b'a'; NAME_MAX + 1];
        let mut doc = Vec::from(&b"<app name=\""[..]);
        doc.extend_from_slice(&long);
        doc.extend_from_slice(b"\"><grant service=\"fs\"/></app>");
        assert!(parse(&doc).is_err());
        // An unknown service word; a doubled grant; an unknown child;
        // stray text; trailing bytes.
        assert!(parse(b"<app name=\"a\"><grant service=\"smell\"/></app>").is_err());
        assert!(parse(b"<app name=\"a\"><grant service=\"fs\"/><grant service=\"fs\"/></app>")
            .is_err());
        assert!(parse(b"<app name=\"a\"><needs service=\"fs\"/></app>").is_err());
        assert!(parse(b"<app name=\"a\">text</app>").is_err());
        assert!(parse(b"<app name=\"a\"><grant service=\"fs\"/></app>trailing").is_err());
        // A childless root: the grants are the point (a no-service app
        // declares `<app name=\"a\"></app>` — parseable, grants
        // nothing; the *empty grant list* is a legal shape).
        assert_eq!(parse(b"<app name=\"a\"></app>").unwrap().rights, 0);
    }

    #[test]
    fn the_grant_budget_refuses_past_eight() {
        // The dictionary is three words and duplicates refuse first,
        // so the budget check is the future dictionary's backstop —
        // pinned here by the only shape that can reach it today: a
        // stream of grants whose first duplicate lands past the
        // budget (the duplicate's refusal and the budget's are both
        // `is_err`; the order is the parse's own).
        let mut doc = Vec::from(&b"<app name=\"a\">"[..]);
        for _ in 0..9 {
            doc.extend_from_slice(b"<grant service=\"fs\"/>");
        }
        doc.extend_from_slice(b"</app>");
        assert!(parse(&doc).is_err());
    }

    #[test]
    fn the_split_takes_the_tail_verbatim_and_trims_the_padding() {
        let mut page = [0u8; 256];
        page[..HELLO.len()].copy_from_slice(HELLO);
        let sig_start = page.len() - SIG_BYTES;
        page[sig_start..].fill(0xAB);
        let (text, sig) = split(&page).unwrap();
        assert_eq!(text, HELLO);
        assert_eq!(sig, &[0xAB; SIG_BYTES][..]);
        assert_eq!(split(&page[..SIG_BYTES - 1]), Err(SplitError::TooShort));
        // Nothing but the tail and padding: the text half is empty.
        let mut empty = [0u8; 128];
        let at = empty.len() - SIG_BYTES;
        empty[at..].fill(1);
        assert_eq!(split(&empty), Err(SplitError::Empty));
        assert!(text.len() <= MANIFEST_MAX);
    }
}
