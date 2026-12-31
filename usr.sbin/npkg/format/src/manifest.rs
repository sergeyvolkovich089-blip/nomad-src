//! Exact Nomad OS capability manifest parser, builder, and sidecar codec.
//!
//! Matches `libexec/servers/exec/src/manifest.rs` and `include/abi/permabi/src/lib.rs`:
//! - Optional prolog: `<?xml version="1.0"?>`
//! - Root: `<app name="[a-z0-9._-]{1,31}" [fs-root="posix"]>`
//! - Children (any order):
//!   - `<grant service="fs|net|timer|auth|media|devices|wayland|..." [handles="1..=65536"]/>`
//!   - `<lib name="[a-z0-9._-]{1,31}" pin="<64 lowercase hex>"/>`
//!   - `<plugin dir="/..."/>` (max 8 dirs, max 63 bytes, requires `fs` grant)
//! - `libs.len() + plugin_dirs.len() <= 63` (`LIB_PINS_MAX`)
//! - Sidecar `<= 4096`: manifest text + optional NUL pad + 64-byte Ed25519 signature
//!   over `SHA-256(image_bytes) || SHA-256(manifest_text)`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{FormatError, LIB_PINS_MAX, MANIFEST_MAX, SIDECAR_MAX, SIG_BYTES, hex_decode_32_lower, hex_encode, sha256};

pub const NAME_MAX: usize = 31;
pub const HANDLES_MAX: u32 = 65_536;
pub const PLUGIN_DIRS_MAX: usize = 8;
pub const PLUGIN_DIR_MAX: usize = 63;

/// Exact service dictionary bits matching `include/abi/permabi/src/lib.rs`.
pub const SERVICE_FS: &str = "fs";
pub const SERVICE_NET: &str = "net";
pub const SERVICE_TIMER: &str = "timer";
pub const SERVICE_AUTH: &str = "auth";
pub const SERVICE_MEDIA: &str = "media";
pub const SERVICE_DEVICES: &str = "devices";
pub const SERVICE_WAYLAND: &str = "wayland";
pub const SERVICE_PKG: &str = "pkg";
pub const SERVICE_INSTALL: &str = "install";
pub const SERVICE_NETCONF: &str = "netconf";
pub const SERVICE_ACCOUNTS: &str = "accounts";
pub const SERVICE_AUDIO: &str = "audio";

pub const RIGHT_FS: u64 = 1;
pub const RIGHT_NET: u64 = 2;
pub const RIGHT_TIMER: u64 = 4;
pub const RIGHT_AUTH: u64 = 8;
pub const RIGHT_MEDIA: u64 = 16;
pub const RIGHT_DEVICES: u64 = 32;
pub const RIGHT_WAYLAND: u64 = 64;
pub const RIGHT_PKG: u64 = 128;
pub const RIGHT_INSTALL: u64 = 256;
pub const RIGHT_NETCONF: u64 = 512;
pub const RIGHT_ACCOUNTS: u64 = 1024;
pub const RIGHT_AUDIO: u64 = 2048;

pub fn service_right(word: &str) -> Option<u64> {
    match word {
        SERVICE_FS => Some(RIGHT_FS),
        SERVICE_NET => Some(RIGHT_NET),
        SERVICE_TIMER => Some(RIGHT_TIMER),
        SERVICE_AUTH => Some(RIGHT_AUTH),
        SERVICE_MEDIA => Some(RIGHT_MEDIA),
        SERVICE_DEVICES => Some(RIGHT_DEVICES),
        SERVICE_WAYLAND => Some(RIGHT_WAYLAND),
        SERVICE_PKG => Some(RIGHT_PKG),
        SERVICE_INSTALL => Some(RIGHT_INSTALL),
        SERVICE_NETCONF => Some(RIGHT_NETCONF),
        SERVICE_ACCOUNTS => Some(RIGHT_ACCOUNTS),
        SERVICE_AUDIO => Some(RIGHT_AUDIO),
        _ => None,
    }
}

/// Returns declared service names in Nomad dictionary order.
pub fn service_names(rights: u64) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (name, bit) in [
        (SERVICE_FS, RIGHT_FS),
        (SERVICE_NET, RIGHT_NET),
        (SERVICE_TIMER, RIGHT_TIMER),
        (SERVICE_AUTH, RIGHT_AUTH),
        (SERVICE_MEDIA, RIGHT_MEDIA),
        (SERVICE_DEVICES, RIGHT_DEVICES),
        (SERVICE_WAYLAND, RIGHT_WAYLAND),
        (SERVICE_PKG, RIGHT_PKG),
        (SERVICE_INSTALL, RIGHT_INSTALL),
        (SERVICE_NETCONF, RIGHT_NETCONF),
        (SERVICE_ACCOUNTS, RIGHT_ACCOUNTS),
        (SERVICE_AUDIO, RIGHT_AUDIO),
    ] {
        if rights & bit != 0 {
            out.push(name);
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibPin {
    pub name: String,
    pub pin: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub name: String,
    pub rights: u64,
    pub fs_handles: u32,
    pub posix_root: bool,
    pub libs: Vec<LibPin>,
    pub plugin_dirs: Vec<String>,
}

impl Manifest {
    pub fn services(&self) -> Vec<&'static str> {
        service_names(self.rights)
    }

    /// Encodes the manifest into canonical Nomad XML bytes.
    pub fn to_xml(&self) -> Result<Vec<u8>, FormatError> {
        if !valid_name(self.name.as_bytes()) {
            return Err(FormatError::BadManifest("invalid app name"));
        }
        if self.posix_root && self.rights & RIGHT_FS == 0 {
            return Err(FormatError::BadManifest("fs-root requires fs grant"));
        }
        if !self.plugin_dirs.is_empty() && self.rights & RIGHT_FS == 0 {
            return Err(FormatError::BadManifest("plugin requires fs grant"));
        }
        if self.fs_handles != 0 && (self.rights & RIGHT_FS == 0 || self.fs_handles > HANDLES_MAX) {
            return Err(FormatError::BadManifest("invalid fs handles quota"));
        }
        if self.plugin_dirs.len() > PLUGIN_DIRS_MAX {
            return Err(FormatError::BadManifest("too many plugin dirs"));
        }
        if self.libs.len().saturating_add(self.plugin_dirs.len()) > LIB_PINS_MAX {
            return Err(FormatError::BadManifest("libs + plugin_dirs exceeds LIB_PINS_MAX (63)"));
        }

        let mut out = String::from("<?xml version=\"1.0\"?>\n<app name=\"");
        out.push_str(&self.name);
        out.push('"');
        if self.posix_root {
            out.push_str(" fs-root=\"posix\"");
        }
        out.push_str(">\n");

        for svc in service_names(self.rights) {
            out.push_str("  <grant service=\"");
            out.push_str(svc);
            out.push('"');
            if svc == SERVICE_FS && self.fs_handles != 0 {
                out.push_str(" handles=\"");
                push_u32(&mut out, self.fs_handles);
                out.push('"');
            }
            out.push_str("/>\n");
        }

        for lib in &self.libs {
            if !valid_name(lib.name.as_bytes()) {
                return Err(FormatError::BadManifest("invalid lib name"));
            }
            out.push_str("  <lib name=\"");
            out.push_str(&lib.name);
            out.push_str("\" pin=\"");
            out.push_str(&hex_encode(&lib.pin));
            out.push_str("\"/>\n");
        }

        for dir in &self.plugin_dirs {
            if !valid_plugin_dir(dir.as_bytes()) {
                return Err(FormatError::BadManifest("invalid plugin dir"));
            }
            out.push_str("  <plugin dir=\"");
            out.push_str(dir);
            out.push_str("\"/>\n");
        }

        out.push_str("</app>\n");
        let bytes = out.into_bytes();
        if bytes.len() > MANIFEST_MAX {
            return Err(FormatError::BadManifest("manifest exceeds MANIFEST_MAX (4017 bytes)"));
        }
        // Re-check against our own fail-closed parser.
        let _ = parse_manifest(&bytes)?;
        Ok(bytes)
    }
}

fn push_u32(out: &mut String, mut n: u32) {
    let mut tmp = [0u8; 10];
    let mut i = tmp.len();
    if n == 0 {
        out.push('0');
        return;
    }
    while n > 0 {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    for &b in &tmp[i..] {
        out.push(b as char);
    }
}

const PROLOG: &[u8] = b"<?xml version=\"1.0\"?>";

const fn name_byte(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')
}

const fn ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

pub fn valid_name(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.len() <= NAME_MAX && bytes.iter().all(|&b| name_byte(b))
}

/// Matches `libshared::entry::valid_plugin_dir`.
pub fn valid_plugin_dir(dir: &[u8]) -> bool {
    dir.len() >= 2
        && dir.len() <= PLUGIN_DIR_MAX
        && dir[0] == b'/'
        && dir.iter().all(|&b| name_byte(b) || b == b'/')
        && dir[1..].split(|&b| b == b'/').all(|c| !c.is_empty() && c != b"." && c != b"..")
}

/// Splits a sidecar page into `(manifest_text, sig_64)`.
pub fn split_sidecar(page: &[u8]) -> Result<(&[u8], [u8; SIG_BYTES]), FormatError> {
    if page.len() < SIG_BYTES || page.len() > SIDECAR_MAX {
        return Err(FormatError::BadManifest("sidecar length out of bounds (64..=4096)"));
    }
    let cut = page.len() - SIG_BYTES;
    let (raw_text, sig_slice) = page.split_at(cut);
    let end = raw_text.iter().position(|&b| b == 0).unwrap_or(raw_text.len());
    let text = &raw_text[..end];
    if text.is_empty() {
        return Err(FormatError::BadManifest("manifest text is empty"));
    }
    let sig: [u8; SIG_BYTES] = sig_slice.try_into().map_err(|_| FormatError::BadSignature)?;
    Ok((text, sig))
}

/// Packs manifest text and a 64-byte signature into a sidecar.
///
/// No padding: a padded 4096-byte page does not fit the `nomad.manifest` fork
/// together with the fork's name. `srv-exec` takes the last 64 bytes as the
/// signature whatever the length.
pub fn pack_sidecar(text: &[u8], sig: &[u8; SIG_BYTES]) -> Result<Vec<u8>, FormatError> {
    if text.is_empty() || text.len() > MANIFEST_MAX || text.contains(&0) {
        return Err(FormatError::BadManifest("manifest text invalid for sidecar"));
    }
    let mut out = Vec::with_capacity(text.len() + SIG_BYTES);
    out.extend_from_slice(text);
    out.extend_from_slice(sig);
    Ok(out)
}

/// Drops the NUL padding of a sidecar page (`mimoza-sign app-sidecar` pads to
/// 4096). The signature covers the text only, so it stays valid.
pub fn compact_sidecar(page: &[u8]) -> Result<Vec<u8>, FormatError> {
    let (text, sig) = split_sidecar(page)?;
    pack_sidecar(text, &sig)
}

/// Computes the 64-byte message signed by `mimoza-sign app-sidecar` and verified by `srv-keys`:
/// `SHA-256(image_bytes) || SHA-256(manifest_text)`.
pub fn sidecar_signing_message(image_bytes: &[u8], manifest_text: &[u8]) -> [u8; 64] {
    let mut msg = [0u8; 64];
    msg[..32].copy_from_slice(&sha256(image_bytes));
    msg[32..].copy_from_slice(&sha256(manifest_text));
    msg
}

/// Signs an executable and its manifest text into a sidecar.
#[cfg(any(test, feature = "sign"))]
pub fn sign_sidecar(
    image_bytes: &[u8],
    manifest_text: &[u8],
    seed: &[u8; 32],
) -> Result<Vec<u8>, FormatError> {
    use ed25519_compact::{KeyPair, Seed};
    let _ = parse_manifest(manifest_text)?;
    let kp = KeyPair::from_seed(Seed::new(*seed));
    let msg = sidecar_signing_message(image_bytes, manifest_text);
    let sig = kp.sk.sign(msg, None);
    let sig_bytes: [u8; 64] = sig[..].try_into().map_err(|_| FormatError::BadSignature)?;
    pack_sidecar(manifest_text, &sig_bytes)
}

/// Parses a Nomad XML capability manifest (fail-closed, exact parity with `srv-exec`).
pub fn parse_manifest(text: &[u8]) -> Result<Manifest, FormatError> {
    if text.len() > MANIFEST_MAX {
        return Err(FormatError::BadManifest("manifest exceeds MANIFEST_MAX"));
    }
    let mut rest = text;
    if let Some(after) = rest.strip_prefix(PROLOG) {
        rest = after;
    }

    rest = skip_ws(rest);
    rest = tag_open(rest, b"app")?;
    let (name_bytes, after) = attr(rest, b"name")?;
    if !valid_name(name_bytes) {
        return Err(FormatError::BadManifest("app: invalid name"));
    }
    let name = core::str::from_utf8(name_bytes)
        .map_err(|_| FormatError::BadManifest("app: non-utf8 name"))?;

    let spaced = skip_ws(after);
    let (posix_root, after) = if spaced.len() < after.len() && spaced.starts_with(b"fs-root") {
        let (root, tail) = attr(spaced, b"fs-root")?;
        if root != b"posix" {
            return Err(FormatError::BadManifest("app: fs-root must be posix"));
        }
        (true, tail)
    } else {
        (false, after)
    };
    rest = after.strip_prefix(b">").ok_or(FormatError::BadManifest("unterminated <app> tag"))?;

    let mut rights = 0u64;
    let mut fs_handles = 0u32;
    let mut libs: Vec<LibPin> = Vec::new();
    let mut plugin_dirs: Vec<String> = Vec::new();

    loop {
        rest = skip_ws(rest);
        if let Some(after) = rest.strip_prefix(b"</app>") {
            rest = after;
            break;
        }
        if rest.starts_with(b"<lib") && matches!(rest.get(4), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            let inner = tag_open(rest, b"lib")?;
            let (lib_name_b, after) = attr(inner, b"name")?;
            if !valid_name(lib_name_b) {
                return Err(FormatError::BadManifest("lib: invalid name"));
            }
            let lib_name = core::str::from_utf8(lib_name_b)
                .map_err(|_| FormatError::BadManifest("lib: invalid utf8"))?;
            if libs.iter().any(|l| l.name == lib_name) {
                return Err(FormatError::BadManifest("lib: duplicate lib name"));
            }
            let (pin_b, after) = attr(skip_ws(after), b"pin")?;
            let pin_s = core::str::from_utf8(pin_b)
                .map_err(|_| FormatError::BadManifest("lib: pin not utf8"))?;
            let pin = hex_decode_32_lower(pin_s)
                .ok_or(FormatError::BadManifest("lib: pin must be 64 lowercase hex digits"))?;
            libs.push(LibPin { name: String::from(lib_name), pin });
            rest = self_close(after)?;
            continue;
        }
        if rest.starts_with(b"<plugin") && matches!(rest.get(7), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            let inner = tag_open(rest, b"plugin")?;
            let (dir_b, after) = attr(inner, b"dir")?;
            if !valid_plugin_dir(dir_b) {
                return Err(FormatError::BadManifest("plugin: invalid dir"));
            }
            let dir_s = core::str::from_utf8(dir_b)
                .map_err(|_| FormatError::BadManifest("plugin: non-utf8 dir"))?;
            if plugin_dirs.iter().any(|d| d == dir_s) {
                return Err(FormatError::BadManifest("plugin: duplicate dir"));
            }
            if plugin_dirs.len() >= PLUGIN_DIRS_MAX {
                return Err(FormatError::BadManifest("plugin: too many dirs"));
            }
            plugin_dirs.push(String::from(dir_s));
            rest = self_close(after)?;
            continue;
        }

        let inner = tag_open(rest, b"grant")?;
        let (word, mut after) = attr(inner, b"service")?;
        let word_s = core::str::from_utf8(word)
            .map_err(|_| FormatError::BadManifest("grant: invalid service"))?;
        let bit = service_right(word_s)
            .ok_or(FormatError::BadManifest("grant: unknown service"))?;
        if rights & bit != 0 {
            return Err(FormatError::BadManifest("grant: duplicate service"));
        }
        rights |= bit;
        let spaced = skip_ws(after);
        if spaced.len() < after.len() && spaced.starts_with(b"handles") {
            if bit != RIGHT_FS {
                return Err(FormatError::BadManifest("grant: handles only valid on fs"));
            }
            let (val, tail) = attr(spaced, b"handles")?;
            fs_handles = parse_handles(val)?;
            after = tail;
        }
        rest = self_close(after)?;
    }

    rest = skip_ws(rest);
    if !rest.is_empty() {
        return Err(FormatError::BadManifest("trailing bytes after </app>"));
    }
    if posix_root && rights & RIGHT_FS == 0 {
        return Err(FormatError::BadManifest("app: fs-root requires fs grant"));
    }
    if !plugin_dirs.is_empty() && rights & RIGHT_FS == 0 {
        return Err(FormatError::BadManifest("plugin: requires fs grant"));
    }
    if libs.len().saturating_add(plugin_dirs.len()) > LIB_PINS_MAX {
        return Err(FormatError::BadManifest("libs + plugin_dirs exceeds LIB_PINS_MAX (63)"));
    }

    Ok(Manifest {
        name: String::from(name),
        rights,
        fs_handles,
        posix_root,
        libs,
        plugin_dirs,
    })
}

fn parse_handles(val: &[u8]) -> Result<u32, FormatError> {
    if val.is_empty() || val.len() > 5 || val[0] == b'0' || !val.iter().all(u8::is_ascii_digit) {
        return Err(FormatError::BadManifest("grant: handles must be 1..=65536"));
    }
    let n = val.iter().fold(0u32, |acc, &d| acc * 10 + u32::from(d - b'0'));
    if n > HANDLES_MAX {
        return Err(FormatError::BadManifest("grant: handles exceeds 65536"));
    }
    Ok(n)
}

fn skip_ws(bytes: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < bytes.len() && ws(bytes[i]) {
        i += 1;
    }
    &bytes[i..]
}

fn tag_open<'a>(bytes: &'a [u8], tag: &[u8]) -> Result<&'a [u8], FormatError> {
    let rest = bytes
        .strip_prefix(b"<")
        .ok_or(FormatError::BadManifest("expected '<'"))?;
    if matches!(rest.first(), Some(b'!' | b'?')) {
        return Err(FormatError::BadManifest("declaration construct rejected"));
    }
    let rest = rest
        .strip_prefix(tag)
        .ok_or(FormatError::BadManifest("unknown element"))?;
    match rest.first() {
        Some(b' ' | b'\t' | b'\r' | b'\n') => Ok(skip_ws(rest)),
        _ => Err(FormatError::BadManifest("unknown element")),
    }
}

fn attr<'a>(bytes: &'a [u8], key: &[u8]) -> Result<(&'a [u8], &'a [u8]), FormatError> {
    let rest = bytes
        .strip_prefix(key)
        .ok_or(FormatError::BadManifest("missing attribute"))?;
    let rest = rest
        .strip_prefix(b"=\"")
        .ok_or(FormatError::BadManifest("attribute must be double-quoted"))?;
    let end = rest
        .iter()
        .position(|&b| b == b'"')
        .ok_or(FormatError::BadManifest("unterminated attribute"))?;
    let val = &rest[..end];
    if val.contains(&b'&') {
        return Err(FormatError::BadManifest("entity references rejected"));
    }
    Ok((val, &rest[end + 1..]))
}

fn self_close(bytes: &[u8]) -> Result<&[u8], FormatError> {
    skip_ws(bytes)
        .strip_prefix(b"/>")
        .ok_or(FormatError::BadManifest("expected '/>'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN_A: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn manifest_roundtrip_and_sidecar() {
        let m = Manifest {
            name: String::from("calc"),
            rights: RIGHT_FS | RIGHT_NET | RIGHT_WAYLAND,
            fs_handles: 512,
            posix_root: true,
            libs: alloc::vec![LibPin {
                name: String::from("libmath.so"),
                pin: hex_decode_32_lower(PIN_A).unwrap(),
            }],
            plugin_dirs: alloc::vec![String::from("/apps/calc/plugins")],
        };
        let xml = m.to_xml().unwrap();
        let parsed = parse_manifest(&xml).unwrap();
        assert_eq!(parsed, m);

        let sidecar = sign_sidecar(b"fake-elf", &xml, &[42u8; 32]).unwrap();
        assert_eq!(sidecar.len(), xml.len() + SIG_BYTES);
        let (text, sig) = split_sidecar(&sidecar).unwrap();
        assert_eq!(text, xml.as_slice());

        // The page `mimoza-sign` writes: same text and signature, padded between.
        let mut padded = alloc::vec![0u8; SIDECAR_MAX];
        padded[..xml.len()].copy_from_slice(&xml);
        padded[SIDECAR_MAX - SIG_BYTES..].copy_from_slice(&sig);
        assert!(!crate::fork_fits(crate::MANIFEST_FORK, padded.len()));
        assert_eq!(compact_sidecar(&padded).unwrap(), sidecar);
    }

    #[test]
    fn longest_manifest_still_fits_its_fork() {
        let text = alloc::vec![b' '; MANIFEST_MAX];
        let sidecar = pack_sidecar(&text, &[1u8; SIG_BYTES]).unwrap();
        assert!(crate::fork_fits(crate::MANIFEST_FORK, sidecar.len()));
        assert!(!crate::fork_fits(crate::MANIFEST_FORK, sidecar.len() + 1));
        assert!(pack_sidecar(&alloc::vec![b' '; MANIFEST_MAX + 1], &[1u8; SIG_BYTES]).is_err());
    }

    #[test]
    fn manifest_rejects_bad_constructs() {
        let bad_cases = [
            "<!DOCTYPE app><app name=\"a\"></app>",
            "<app name=\"a\"><grant service=\"smell\"/></app>",
            "<app name=\"a\"><grant service=\"fs\"/><grant service=\"fs\"/></app>",
            "<app name=\"a\"><grant service=\"net\" handles=\"10\"/></app>",
            "<app name=\"a\"><grant service=\"fs\" handles=\"0\"/></app>",
            "<app name=\"a\" fs-root=\"posix\"></app>",
            "<app name=\"a\"><plugin dir=\"/apps/a/plug\"/></app>",
            "<app name=\"a\"><grant service=\"fs\"/><plugin dir=\"relative\"/></app>",
            "<app name=\"a\"><grant service=\"fs\"/><plugin dir=\"/apps/../x\"/></app>",
            "<app name=\"a\"><lib name=\"x.so\" pin=\"ABCD\"/></app>",
            "<app name=\"a\"></app>trailing",
            "<app name=\"Bad\"></app>",
        ];
        for case in bad_cases {
            assert!(parse_manifest(case.as_bytes()).is_err(), "should reject: {case}");
        }
    }

    #[test]
    fn manifest_enforces_lib_pins_max() {
        let mut libs = Vec::new();
        for i in 0..=LIB_PINS_MAX {
            libs.push(LibPin {
                name: alloc::format!("lib{i}.so"),
                pin: [i as u8; 32],
            });
        }
        let m = Manifest {
            name: String::from("big"),
            rights: RIGHT_FS,
            fs_handles: 0,
            posix_root: false,
            libs,
            plugin_dirs: Vec::new(),
        };
        assert!(m.to_xml().is_err());
    }
}
