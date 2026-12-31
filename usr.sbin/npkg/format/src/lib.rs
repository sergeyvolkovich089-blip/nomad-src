//! Core package format primitives for Nomad OS (`npkg`).
//!
//! Strictly scoped to `/apps`: OS updates and system directory mutations
//! (`/system`, `/boot`, `/nomad`, `/lib`, `/dev`, `/proc`, `/etc`, `/home`, `/tmp`)
//! are rejected fail-closed by design.

#![no_std]

extern crate alloc;

pub mod archive;
pub mod desktop;
pub mod elf;
pub mod index;
pub mod manifest;
pub mod receipt;

use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Nomad OS /apps filesystem layout (never /system/apps)
// ---------------------------------------------------------------------------

pub const APPS_ROOT: &str = "/apps";
pub const STORE_DIR: &str = "/apps/.store";
pub const DB_DIR: &str = "/apps/.db";
pub const STATE_DB_PATH: &str = "/apps/.db/state.db";
pub const RECEIPTS_DIR: &str = "/apps/.db/receipts";
pub const GENERATIONS_DIR: &str = "/apps/.db/generations";
/// The repositories, a file each.
pub const SOURCES_DIR: &str = "/apps/.db/sources";
pub const DATATYPES_DIR: &str = "/apps/.datatypes";
pub const THEMES_DIR: &str = "/apps/.themes";

/// Extended attribute / fork name read by `srv-exec` (`permabi::MANIFEST_FORK`).
pub const MANIFEST_FORK: &str = "nomad.manifest";
/// Extended attribute / fork name carrying the package's `InstallReceipt` on `pkg.meta`.
pub const RECEIPT_FORK: &str = "nomad.pkg.receipt";
/// Extended attribute / fork name read by GiraffaDesktop `ForkAppResources`.
pub const GIRAFFA_MANIFEST_FORK: &str = "file.mf";

/// What the desktop reads about an app, in its folder under `/apps`. Written by
/// the store: a file of this name in a package is not looked at.
pub const DESKTOP_ENTRY: &str = "desktop.giraffa-app";

/// Package archive magic and domain separator for Ed25519 signatures.
pub const NPK_MAGIC: [u8; 4] = *b"NPK1";
pub const NPK_VERSION: u16 = 1;
pub const NPK_SIGN_DOMAIN: &[u8] = b"NOMAD-PKG-V1\0";

/// Installation receipt magic and format version.
pub const RECEIPT_MAGIC: [u8; 5] = *b"NRCP1";
pub const RECEIPT_VERSION: u16 = 1;

/// Fixed sizes aligned with `libtrust` and `permabi`.
pub const ALG_ED25519: u16 = 1;
pub const CERT_LEN: usize = 512;
pub const MAX_CHAIN: usize = 7;
pub const SIG_BYTES: usize = 64;
pub const HASH_BYTES: usize = 32;
pub const SIDECAR_MAX: usize = 4096;

/// `srv-fs` takes a fork as one page holding `name NUL value` (`FS_OP_XSET`),
/// so a name and its value share these bytes.
pub const FORK_PAGE: usize = 4096;
/// Forks one file may carry (`FS_XATTR_MAX_NAMES`), `nomad.manifest` included.
pub const FORKS_PER_FILE_MAX: usize = 64;

/// Whether a fork can be stored by `srv-fs` at all.
pub const fn fork_fits(name: &str, value_len: usize) -> bool {
    name.len() + 1 + value_len <= FORK_PAGE
}

/// The longest manifest text whose sidecar still fits the `nomad.manifest` fork.
pub const MANIFEST_MAX: usize = FORK_PAGE - (MANIFEST_FORK.len() + 1) - SIG_BYTES;
pub const LIB_PINS_MAX: usize = 63;

/// Offset in seconds between 1601-01-01 (Nomad/HLFS/libtrust epoch) and 1970-01-01.
pub const EPOCH_1601_TO_1970_SECS: u64 = 11_644_473_600;

/// Forbidden top-level prefixes that a package may NEVER target (OS updates are out of scope).
pub const FORBIDDEN_PREFIXES: &[&str] = &[
    "/system",
    "/boot",
    "/nomad",
    "/lib",
    "/dev",
    "/proc",
    "/etc",
    "/home",
    "/tmp",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    BadMagic,
    UnsupportedVersion,
    BadPackageKind,
    BadFileKind,
    BadAlg,
    BadName,
    BadVersion,
    BadPath,
    BadForkName,
    DuplicateFork,
    /// `name NUL value` does not fit the one page `srv-fs` stores a fork from.
    ForkTooLarge,
    TooManyForks,
    ForbiddenSystemPath,
    DuplicatePath,
    Truncated,
    TrailingBytes,
    BadDigest,
    BadSignature,
    BadManifest(&'static str),
    BadElf(&'static str),
    TooLarge,
    TooManyCerts,
}

impl core::fmt::Display for FormatError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadMagic => f.write_str("bad magic bytes"),
            Self::UnsupportedVersion => f.write_str("unsupported format version"),
            Self::BadPackageKind => f.write_str("unsupported package kind or a file the kind does not allow"),
            Self::BadFileKind => f.write_str("invalid file kind"),
            Self::BadAlg => f.write_str("unsupported signature algorithm"),
            Self::BadName => f.write_str("invalid package name"),
            Self::BadVersion => f.write_str("invalid package version"),
            Self::BadPath => f.write_str("invalid path"),
            Self::BadForkName => f.write_str("invalid or reserved fork name"),
            Self::DuplicateFork => f.write_str("duplicate fork name on file"),
            Self::ForkTooLarge => f.write_str(
                "fork exceeds 4096 bytes with its name (ship larger resources as files under res/)",
            ),
            Self::TooManyForks => f.write_str("too many forks on one file (64 with nomad.manifest)"),
            Self::ForbiddenSystemPath => f.write_str("path targets forbidden OS/system prefix"),
            Self::DuplicatePath => f.write_str("duplicate path in archive"),
            Self::Truncated => f.write_str("truncated binary input"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes"),
            Self::BadDigest => f.write_str("SHA-256 digest mismatch"),
            Self::BadSignature => f.write_str("invalid Ed25519 signature"),
            Self::BadManifest(msg) => write!(f, "invalid manifest: {msg}"),
            Self::BadElf(msg) => write!(f, "invalid ELF64: {msg}"),
            Self::TooLarge => f.write_str("item exceeds size limit"),
            Self::TooManyCerts => f.write_str("certificate chain exceeds MAX_CHAIN (7)"),
        }
    }
}

/// Computes SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Lowercase hex encoder (no_std).
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Lowercase-only strict hex decoder.
pub fn hex_decode_lower(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = from_hex_lower(pair[0])?;
        let lo = from_hex_lower(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Decodes exactly 64 lowercase hex characters into a 32-byte array.
pub fn hex_decode_32_lower(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let v = hex_decode_lower(s)?;
    v.try_into().ok()
}

const fn from_hex_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Validates a Nomad package/app/lib name: `[a-z0-9._-]{1,31}`, not `.` or `..`.
pub fn validate_pkg_name(name: &str) -> Result<(), FormatError> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > manifest::NAME_MAX || name == "." || name == ".." {
        return Err(FormatError::BadName);
    }
    if !b.iter().all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')) {
        return Err(FormatError::BadName);
    }
    if b[0] == b'.' {
        return Err(FormatError::BadName);
    }
    Ok(())
}

/// Validates a package version string: `[a-z0-9._+-]{1,32}`, no leading dot or `..`.
pub fn validate_version(ver: &str) -> Result<(), FormatError> {
    let b = ver.as_bytes();
    if b.is_empty() || b.len() > 32 || b[0] == b'.' || ver.contains("..") {
        return Err(FormatError::BadVersion);
    }
    if !b.iter().all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'+' | b'-')) {
        return Err(FormatError::BadVersion);
    }
    Ok(())
}

/// Validates a relative path inside a package or store derivation.
/// Rejects leading `/`, trailing `/`, empty segments, `.`, `..`, NUL, and control chars.
pub fn validate_rel_path(path: &str) -> Result<(), FormatError> {
    if path.is_empty() || path.len() > 240 {
        return Err(FormatError::BadPath);
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(FormatError::BadPath);
    }
    if path.bytes().any(|b| b == 0 || b < 0x20 || b == b'\\') {
        return Err(FormatError::BadPath);
    }
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." || comp == ".forks" {
            return Err(FormatError::BadPath);
        }
    }
    Ok(())
}

/// Validates a GiraffaDesktop / Nomad extra fork name (e.g. `file.mf`, `idle.svg`).
/// Rejects reserved OS forks (`nomad.manifest`, `nomad.pkg.receipt`), separators, and control chars.
pub fn validate_fork_name(name: &str) -> Result<(), FormatError> {
    if name.is_empty() || name.len() > 63 || name == "." || name == ".." {
        return Err(FormatError::BadForkName);
    }
    if name == MANIFEST_FORK || name == RECEIPT_FORK {
        return Err(FormatError::BadForkName);
    }
    if name
        .bytes()
        .any(|b| !(0x21..=0x7e).contains(&b) || b == b'/' || b == b'\\' || b == b':')
    {
        return Err(FormatError::BadForkName);
    }
    Ok(())
}

/// Ensures an absolute path lives strictly inside `/apps` and never touches OS/system paths.
pub fn ensure_apps_scoped_path(path: &str) -> Result<(), FormatError> {
    if path.is_empty() || !path.starts_with('/') || path.bytes().any(|b| b == 0 || b == b'\\') {
        return Err(FormatError::BadPath);
    }
    if path != "/" {
        for comp in path[1..].split('/') {
            if comp.is_empty() || comp == "." || comp == ".." {
                return Err(FormatError::BadPath);
            }
        }
    }
    for forbidden in FORBIDDEN_PREFIXES {
        if path == *forbidden || path.strip_prefix(forbidden).is_some_and(|r| r.starts_with('/')) {
            return Err(FormatError::ForbiddenSystemPath);
        }
    }
    if path == APPS_ROOT || path.starts_with("/apps/") {
        Ok(())
    } else {
        Err(FormatError::ForbiddenSystemPath)
    }
}

/// Converts a Unix timestamp in seconds to Nomad/libtrust 1601-epoch nanoseconds.
pub const fn unix_secs_to_1601_ns(unix_secs: u64) -> u64 {
    unix_secs.saturating_add(EPOCH_1601_TO_1970_SECS).saturating_mul(1_000_000_000)
}

/// Formats `<hash16>-<name>-<version>` store derivation identifier.
pub fn make_store_id(digest: &[u8; 32], name: &str, version: &str) -> String {
    let mut s = String::with_capacity(16 + 1 + name.len() + 1 + version.len());
    s.push_str(&hex_encode(&digest[..8]));
    s.push('-');
    s.push_str(name);
    s.push('-');
    s.push_str(version);
    s
}

// ---------------------------------------------------------------------------
// Minimal deterministic binary reader/writer helpers
// ---------------------------------------------------------------------------

pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self { buf: Vec::with_capacity(cap) }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn put_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn put_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn put_bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    pub fn put_len_bytes(&mut self, b: &[u8]) -> Result<(), FormatError> {
        let len = u32::try_from(b.len()).map_err(|_| FormatError::TooLarge)?;
        self.put_u32(len);
        self.put_bytes(b);
        Ok(())
    }

    pub fn put_str(&mut self, s: &str) -> Result<(), FormatError> {
        let len = u16::try_from(s.len()).map_err(|_| FormatError::TooLarge)?;
        self.put_u16(len);
        self.put_bytes(s.as_bytes());
        Ok(())
    }
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn finish(&self) -> Result<(), FormatError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(FormatError::TrailingBytes)
        }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self.pos.checked_add(n).ok_or(FormatError::Truncated)?;
        let slice = self.data.get(self.pos..end).ok_or(FormatError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn take_array<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        let s = self.take(N)?;
        s.try_into().map_err(|_| FormatError::Truncated)
    }

    pub fn take_u8(&mut self) -> Result<u8, FormatError> {
        Ok(self.take(1)?[0])
    }

    pub fn take_u16(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_le_bytes(self.take_array::<2>()?))
    }

    pub fn take_u32(&mut self) -> Result<u32, FormatError> {
        Ok(u32::from_le_bytes(self.take_array::<4>()?))
    }

    pub fn take_u64(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_le_bytes(self.take_array::<8>()?))
    }

    pub fn take_len_bytes(&mut self) -> Result<&'a [u8], FormatError> {
        let len = self.take_u32()? as usize;
        self.take(len)
    }

    pub fn take_str(&mut self) -> Result<&'a str, FormatError> {
        let len = self.take_u16()? as usize;
        let bytes = self.take(len)?;
        core::str::from_utf8(bytes).map_err(|_| FormatError::BadPath)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_validation_rejects_system_and_escapes() {
        assert!(ensure_apps_scoped_path("/apps").is_ok());
        assert!(ensure_apps_scoped_path("/apps/calc/bin/calc").is_ok());
        assert!(ensure_apps_scoped_path("/apps/.store/abc-libfoo-1.0").is_ok());

        for bad in [
            "/system",
            "/system/apps",
            "/system/apps/calc",
            "/system/lib/libfoo.so",
            "/system/binaries/ld",
            "/boot/kernel.elf",
            "/nomad/init.elf",
            "/lib/libfoo.so",
            "/dev/null",
            "/proc/mounts",
            "/etc/passwd",
            "/home/alice",
            "/tmp/x",
            "/apps/../system/apps/x",
            "/apps/foo/./bar",
            "/apps//foo",
            "apps/foo",
            "/apps\0/foo",
        ] {
            assert!(ensure_apps_scoped_path(bad).is_err(), "must reject {bad}");
        }
    }

    #[test]
    fn name_version_and_rel_path_validation() {
        assert!(validate_pkg_name("my-app_1.0").is_ok());
        assert!(validate_pkg_name("libmath.so").is_ok());
        assert!(validate_pkg_name("").is_err());
        assert!(validate_pkg_name("MyApp").is_err());
        assert!(validate_pkg_name(".hidden").is_err());
        assert!(validate_pkg_name("a/b").is_err());
        assert!(validate_pkg_name(&"a".repeat(32)).is_err());

        assert!(validate_version("1.2.3-rc1+build7").is_ok());
        assert!(validate_version("..1").is_err());
        assert!(validate_version(".1").is_err());
        assert!(validate_version("1/2").is_err());

        assert!(validate_rel_path("bin/hello").is_ok());
        assert!(validate_rel_path("lib/libmath.so").is_ok());
        assert!(validate_rel_path("/bin/hello").is_err());
        assert!(validate_rel_path("bin/../lib").is_err());
        assert!(validate_rel_path("bin/.forks/x").is_err());
        assert!(validate_rel_path("bin/").is_err());
    }
}
