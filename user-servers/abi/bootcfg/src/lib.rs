//! The boot VarTable: the frozen configuration format the loader bakes
//! into every server's config window and every server's `vars` module
//! reads.
//!
//! # Port note
//!
//! This crate is the userspace-local replacement for the old kernel's
//! `shared/boot_protocol` crate (absent from the port's tree — the old
//! kernel is gone). The **format is byte-identical**: the header, the
//! entries, the string pool, the FNV-1a var ids — the loader (srv-init,
//! now the nomad process loader) writes them, the servers read them,
//! and the userspace's own host tests (timer's `vars.rs`, dev's
//! `config.rs`) bake tables in this exact shape, pinning the layout
//! from both sides.
//!
//! # The layout (little-endian, offsets in bytes)
//!
//! ```text
//! +0   format_version: u64      VAR_FORMAT_VERSION
//! +8   count:          u64      entries that follow
//! +16  entries_off:    u64      where entries start (40)
//! +24  strings_off:    u64      where the string pool starts
//! +32  strings_len:    u64      the string pool's byte length
//! +40  entry[count]:   5 × u64  { id, kind, value, str_off, str_len }
//! ..   strings:        [u8]     NUL-terminated UTF-8 strings
//! ```
//!
//! The pointer fields are **byte offsets from the table base** (the
//! module form: the table is position-independent, the server adds its
//! own mapped window address — the old loader's contract, kept).
//!
//! # The layout constants
//!
//! The placement constants ([`USER_TLS_WINDOW`], [`MODULE_BASE_ARENA`],
//! [`BOOT_PAGE_SIZE`]) are the **port's own convention** now: on nomad
//! the loader (not the kernel) owns placement — see libnomad's
//! `loader::layout`. They keep their old values so the servers'
//! placement math is unchanged.

// The frozen reader is `no_std` (the port's own audit note — auth's
// composition root pinned this one-line fix): the types are
// core-compatible, the host tests keep their own `std`.
#![no_std]

/// The format word the loader stamps and every reader pins.
pub const VAR_FORMAT_VERSION: u64 = 5;

/// A variable whose value is one `u64`.
pub const VAR_KIND_U64: u64 = 1;
/// A variable whose value is a NUL-terminated string.
pub const VAR_KIND_STRING: u64 = 2;

/// The page size the whole boot protocol assumes (4 KiB).
pub const BOOT_PAGE_SIZE: u64 = 0x1000;

/// The placement arena every module's segments are bump-placed in
/// (the loader's IMAGE_BASE — see libnomad `loader::layout`).
pub const MODULE_BASE_ARENA: u64 = 0x0000_0001_0000_0000;

/// The TLS window's ceiling (the placement convention's top; servers
/// are `#[thread_local]`-free in v1, the constant pins the old
/// arithmetic for the day they are not).
pub const USER_TLS_WINDOW: u64 = 0x0000_0001_4000_0000;

/// The FNV-1a var id: the frozen hash of a variable's name (the same
/// 64-bit FNV-1a the loader wrote — offset basis 0xCBF29CE484222325,
/// prime 0x100000001B3, over the name's UTF-8 bytes).
pub const fn var_id(name: &str) -> u64 {
    let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
    let bytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x100_0000_01B3);
        i += 1;
    }
    hash
}

/// Why a window refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarError {
    /// The window is shorter than its own header.
    Truncated,
    /// The format word is not [`VAR_FORMAT_VERSION`].
    Version,
    /// The offsets/lengths escape the window (a lying table).
    Layout,
    /// No entry carries the id.
    NotFound,
    /// The entry's kind does not match the requested read.
    Kind,
    /// A string entry's bytes are not valid UTF-8.
    Utf8,
}

/// The `vars` module: the bounds-checked reader over a mapped window.
pub mod vars {
    use super::{VarError, VAR_FORMAT_VERSION, VAR_KIND_STRING, VAR_KIND_U64};

    /// The header sizes (bytes).
    const HEADER: usize = 40;
    const ENTRY: usize = 40;

    /// A validated, read-only view of one VarTable window.
    #[derive(Clone, Copy)]
    pub struct VarWindow<'a> {
        bytes: &'a [u8],
        count: usize,
        entries_off: usize,
        strings_off: usize,
        strings_len: usize,
    }

    impl<'a> VarWindow<'a> {
        /// Validates and opens the window (fail-closed: a lying
        /// window refuses, never overruns).
        pub fn open(bytes: &'a [u8]) -> Result<Self, VarError> {
            if bytes.len() < HEADER {
                return Err(VarError::Truncated);
            }
            let version = read_u64(bytes, 0);
            if version != VAR_FORMAT_VERSION {
                return Err(VarError::Version);
            }
            let count = read_u64(bytes, 8) as usize;
            let entries_off = read_u64(bytes, 16) as usize;
            let strings_off = read_u64(bytes, 24) as usize;
            let strings_len = read_u64(bytes, 32) as usize;
            // Every offset must land inside the window; the entries
            // region is count × 40 bytes.
            let entries_end = entries_off
                .checked_add(count.checked_mul(ENTRY).ok_or(VarError::Layout)?)
                .ok_or(VarError::Layout)?;
            let strings_end = strings_off
                .checked_add(strings_len)
                .ok_or(VarError::Layout)?;
            if entries_off < HEADER
                || entries_end > bytes.len()
                || strings_end > bytes.len()
                || strings_off < entries_end.min(bytes.len())
            {
                return Err(VarError::Layout);
            }
            Ok(Self {
                bytes,
                count,
                entries_off,
                strings_off,
                strings_len,
            })
        }

        fn entry(&self, index: usize) -> Option<(u64, u64, u64, u64, u64)> {
            if index >= self.count {
                return None;
            }
            let off = self.entries_off + index * ENTRY;
            Some((
                read_u64(self.bytes, off),
                read_u64(self.bytes, off + 8),
                read_u64(self.bytes, off + 16),
                read_u64(self.bytes, off + 24),
                read_u64(self.bytes, off + 32),
            ))
        }

        fn find(&self, id: u64) -> Option<(u64, u64, u64, u64, u64)> {
            (0..self.count).find_map(|i| {
                let e = self.entry(i)?;
                (e.0 == id).then_some(e)
            })
        }

        /// Reads one `u64` variable.
        pub fn u64_var(&self, id: u64) -> Result<u64, VarError> {
            let (_, kind, value, _, _) = self.find(id).ok_or(VarError::NotFound)?;
            if kind != VAR_KIND_U64 {
                return Err(VarError::Kind);
            }
            Ok(value)
        }

        /// Reads one string variable (the NUL is not included).
        pub fn str_var(&self, id: u64) -> Result<&'a str, VarError> {
            let (_, kind, _, str_off, str_len) = self.find(id).ok_or(VarError::NotFound)?;
            if kind != VAR_KIND_STRING {
                return Err(VarError::Kind);
            }
            let start = self.strings_off + str_off as usize;
            let end = start + str_len as usize;
            if end > self.bytes.len() || str_len as usize > self.strings_len {
                return Err(VarError::Layout);
            }
            core::str::from_utf8(&self.bytes[start..end]).map_err(|_| VarError::Utf8)
        }

        /// The window's own bytes (composition diagnostics).
        pub fn bytes(&self) -> &'a [u8] {
            self.bytes
        }
    }

    impl core::fmt::Debug for VarWindow<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("VarWindow")
                .field("count", &self.count)
                .field("bytes", &self.bytes.len())
                .finish()
        }
    }

    fn read_u64(b: &[u8], off: usize) -> u64 {
        let mut w = [0u8; 8];
        w.copy_from_slice(&b[off..off + 8]);
        u64::from_le_bytes(w)
    }
}

pub use vars::VarWindow;

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds one module-form VarTable (the same builder the timer
    /// server's host tests use — the layout pinned from the reader's
    /// side and the writer's side at once).
    fn table(vars: &[(u64, u64, Option<u64>, Option<&str>)]) -> std::vec::Vec<u8> {
        let count = vars.len() as u64;
        let entries_off = 40usize;
        let strings_off = entries_off + vars.len() * 40;
        let mut strings: std::vec::Vec<u8> = std::vec::Vec::new();
        let mut entries: std::vec::Vec<u8> = std::vec::Vec::new();
        for &(id, kind, u64v, strv) in vars {
            entries.extend_from_slice(&id.to_le_bytes());
            entries.extend_from_slice(&kind.to_le_bytes());
            match (u64v, strv) {
                (Some(v), _) => {
                    entries.extend_from_slice(&v.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                }
                (None, Some(s)) => {
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&strings.len().to_le_bytes());
                    strings.extend_from_slice(s.as_bytes());
                    strings.push(0);
                    entries.extend_from_slice(&(s.len() as u64).to_le_bytes());
                }
                _ => {
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                }
            }
        }
        let mut out = std::vec::Vec::new();
        out.extend_from_slice(&VAR_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&(entries_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u64).to_le_bytes());
        out.extend_from_slice(&entries);
        out.extend_from_slice(&strings);
        out
    }

    extern crate std;

    #[test]
    fn fnv1a_is_the_frozen_hash() {
        // FNV-1a 64-bit reference vectors (the loader wrote these
        // same values — changing the hash breaks every baked table).
        assert_eq!(var_id(""), 0xCBF2_9CE4_8422_2325);
        assert_eq!(var_id("a"), 0xAF63_DC4C_8601_EC8C);
        assert_eq!(var_id("timer.backend"), var_id("timer.backend"));
        assert_ne!(var_id("timer.base"), var_id("timer.backend"));
    }

    #[test]
    fn reads_u64_and_string() {
        let backend_id = var_id("timer.backend");
        let base_id = var_id("timer.base");
        let t = table(&[
            (backend_id, VAR_KIND_STRING, None, Some("hpet")),
            (base_id, VAR_KIND_U64, Some(0xFED0_0000), None),
        ]);
        let w = VarWindow::open(&t).unwrap();
        assert_eq!(w.str_var(backend_id).unwrap(), "hpet");
        assert_eq!(w.u64_var(base_id).unwrap(), 0xFED0_0000);
        assert_eq!(w.u64_var(var_id("nope")).err(), Some(VarError::NotFound));
        // Kind mismatch refuses.
        assert_eq!(w.u64_var(backend_id).err(), Some(VarError::Kind));
        assert_eq!(w.str_var(base_id).err(), Some(VarError::Kind));
    }

    #[test]
    fn lying_windows_refuse() {
        assert_eq!(VarWindow::open(&[0u8; 39]).err(), Some(VarError::Truncated));
        let mut bad = table(&[(var_id("x"), VAR_KIND_U64, Some(1), None)]);
        bad[0] = 0xFF; // wrong version
        assert_eq!(VarWindow::open(&bad).err(), Some(VarError::Version));
        // Offsets escaping the window refuse (Layout).
        let mut evil = table(&[(var_id("x"), VAR_KIND_U64, Some(1), None)]);
        evil[16..24].copy_from_slice(&u64::MAX.to_le_bytes()); // entries_off
        assert_eq!(VarWindow::open(&evil).err(), Some(VarError::Layout));
    }
}
