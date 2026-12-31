//! The boot pack: one file on the ESP (`/nomad/boot.pak`) carrying
//! everything init raises at boot, so init itself embeds nothing.
//!
//! The loader reads the file, checks this layout and hands the kernel
//! its physical span; the kernel seeds init one read-only frame-range
//! cap over it (`BOOT_CAP_PACK`); init maps it and finds files by name.
//! The Zig mirror is `kernel/bootloader/core/bootpak.zig` — change both
//! together and bump [`VERSION`].
//!
//! ```text
//! 0      header (64 bytes)
//!          magic      [8]  "NMDBPAK1"
//!          version    u32  1
//!          count      u32  entries (≤ MAX_ENTRIES)
//!          total_len  u64  bytes of the pack (≤ the file)
//!          table_off  u64  64
//!          reserved   [32] zero
//! 64     entries (64 bytes each)
//!          name       [48] ASCII [A-Za-z0-9._-], NUL-padded, non-empty
//!          off        u64  page-aligned, past the table
//!          len        u64  off + len ≤ total_len
//! ...    file bytes, each at its page-aligned offset
//! ```
//!
//! Names are unique. One file is special: [`PLAN`], the boot plan text
//! init reads (its grammar lives with init's roles, `srv_init::bootplan`).

#![no_std]

#[cfg(feature = "std")]
extern crate std;

pub const MAGIC: [u8; 8] = *b"NMDBPAK1";
pub const VERSION: u32 = 1;
pub const HEADER_LEN: usize = 64;
pub const ENTRY_LEN: usize = 64;
pub const NAME_LEN: usize = 48;
pub const MAX_ENTRIES: usize = 256;
pub const ALIGN: u64 = 4096;
/// The boot plan's file name.
pub const PLAN: &str = "boot.plan";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Short,
    Magic,
    Version,
    TooMany,
    BadTable,
    BadName,
    DuplicateName,
    BadSpan,
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn name_char_ok(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
}

/// The stored name: the bytes before the first NUL, every byte past it
/// NUL, the alphabet checked.
fn name_of(raw: &[u8]) -> Result<&str, Error> {
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    let (name, pad) = raw.split_at(end);
    if name.is_empty() || !name.iter().all(|&c| name_char_ok(c)) || pad.iter().any(|&c| c != 0) {
        return Err(Error::BadName);
    }
    // SAFETY-free: the alphabet is ASCII.
    core::str::from_utf8(name).map_err(|_| Error::BadName)
}

/// A validated pack over its bytes.
#[derive(Clone, Copy)]
pub struct Pack<'a> {
    bytes: &'a [u8],
    count: usize,
}

/// One file of the pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File<'a> {
    pub name: &'a str,
    /// The file's offset in the pack (page-aligned).
    pub off: u64,
    pub data: &'a [u8],
}

impl<'a> Pack<'a> {
    /// Checks the whole layout once; every later access is in bounds.
    pub fn open(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::Short);
        }
        if bytes[..8] != MAGIC {
            return Err(Error::Magic);
        }
        if u32_at(bytes, 8) != VERSION {
            return Err(Error::Version);
        }
        let count = u32_at(bytes, 12) as usize;
        if count > MAX_ENTRIES {
            return Err(Error::TooMany);
        }
        let total = u64_at(bytes, 16);
        if total > bytes.len() as u64 || total < HEADER_LEN as u64 {
            return Err(Error::Short);
        }
        if u64_at(bytes, 24) != HEADER_LEN as u64 {
            return Err(Error::BadTable);
        }
        let table_end = (HEADER_LEN + count * ENTRY_LEN) as u64;
        if table_end > total {
            return Err(Error::BadTable);
        }
        let bytes = &bytes[..total as usize];
        let pack = Self { bytes, count };
        for i in 0..count {
            let e = pack.raw_entry(i);
            let name = name_of(&e[..NAME_LEN])?;
            let off = u64_at(e, 48);
            let len = u64_at(e, 56);
            if off % ALIGN != 0 || off < table_end || off.checked_add(len).is_none_or(|end| end > total) {
                return Err(Error::BadSpan);
            }
            for j in 0..i {
                if name_of(&pack.raw_entry(j)[..NAME_LEN])? == name {
                    return Err(Error::DuplicateName);
                }
            }
        }
        Ok(pack)
    }

    fn raw_entry(&self, i: usize) -> &'a [u8] {
        let at = HEADER_LEN + i * ENTRY_LEN;
        &self.bytes[at..at + ENTRY_LEN]
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The pack's own length (the header's `total_len`).
    pub fn total_len(&self) -> usize {
        self.bytes.len()
    }

    pub fn get(&self, i: usize) -> Option<File<'a>> {
        if i >= self.count {
            return None;
        }
        let e = self.raw_entry(i);
        let name = name_of(&e[..NAME_LEN]).ok()?;
        let off = u64_at(e, 48);
        let len = u64_at(e, 56);
        Some(File { name, off, data: &self.bytes[off as usize..(off + len) as usize] })
    }

    pub fn files(&self) -> impl Iterator<Item = File<'a>> + '_ {
        (0..self.count).filter_map(move |i| self.get(i))
    }

    pub fn find(&self, name: &str) -> Option<File<'a>> {
        self.files().find(|f| f.name == name)
    }
}

/// Builds a pack (build-bundle's side). Names must pass the alphabet.
#[cfg(feature = "std")]
pub fn write(files: &[(&str, &[u8])]) -> Result<std::vec::Vec<u8>, Error> {
    use std::vec::Vec;
    if files.len() > MAX_ENTRIES {
        return Err(Error::TooMany);
    }
    let align = |n: u64| n.div_ceil(ALIGN) * ALIGN;
    let table_end = (HEADER_LEN + files.len() * ENTRY_LEN) as u64;
    let mut at = align(table_end);
    let mut table = Vec::new();
    for (i, (name, data)) in files.iter().enumerate() {
        if name.is_empty() || name.len() > NAME_LEN || !name.bytes().all(name_char_ok) {
            return Err(Error::BadName);
        }
        if files[..i].iter().any(|(n, _)| n == name) {
            return Err(Error::DuplicateName);
        }
        let mut raw = [0u8; NAME_LEN];
        raw[..name.len()].copy_from_slice(name.as_bytes());
        table.extend_from_slice(&raw);
        table.extend_from_slice(&at.to_le_bytes());
        table.extend_from_slice(&(data.len() as u64).to_le_bytes());
        at = align(at + data.len() as u64);
    }
    let total = at.max(align(table_end));
    let mut out = std::vec![0u8; total as usize];
    out[..8].copy_from_slice(&MAGIC);
    out[8..12].copy_from_slice(&VERSION.to_le_bytes());
    out[12..16].copy_from_slice(&(files.len() as u32).to_le_bytes());
    out[16..24].copy_from_slice(&total.to_le_bytes());
    out[24..32].copy_from_slice(&(HEADER_LEN as u64).to_le_bytes());
    out[HEADER_LEN..HEADER_LEN + table.len()].copy_from_slice(&table);
    for (i, (_, data)) in files.iter().enumerate() {
        let off = u64_at(&table, i * ENTRY_LEN + 48) as usize;
        out[off..off + data.len()].copy_from_slice(data);
    }
    Ok(out)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn sample() -> Vec<u8> {
        write(&[("boot.plan", b"timer timer 120 srv-timer\n"), ("srv-timer", &[0xAB; 5000]), ("empty", b"")]).unwrap()
    }

    #[test]
    fn round_trip() {
        let bytes = sample();
        let p = Pack::open(&bytes).unwrap();
        assert_eq!(p.len(), 3);
        let t = p.find("srv-timer").unwrap();
        assert_eq!(t.data.len(), 5000);
        assert_eq!(t.off % ALIGN, 0);
        assert!(t.data.iter().all(|&b| b == 0xAB));
        assert_eq!(p.find(PLAN).unwrap().data, b"timer timer 120 srv-timer\n");
        assert_eq!(p.find("empty").unwrap().data, b"");
        assert!(p.find("nope").is_none());
        assert_eq!(p.total_len() % ALIGN as usize, 0);
    }

    #[test]
    fn trailing_bytes_past_total_are_ignored() {
        let mut bytes = sample();
        bytes.extend_from_slice(&[0xFF; 100]); // the firmware's page rounding
        assert_eq!(Pack::open(&bytes).unwrap().total_len(), bytes.len() - 100);
    }

    #[test]
    fn hostile_layouts_refuse() {
        let good = sample();
        let mut b = good.clone();
        b[0] = b'X';
        assert_eq!(Pack::open(&b).err(), Some(Error::Magic));
        let mut b = good.clone();
        b[8] = 2;
        assert_eq!(Pack::open(&b).err(), Some(Error::Version));
        let mut b = good.clone();
        b[12..16].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(Pack::open(&b).err(), Some(Error::TooMany));
        // A span running past the pack.
        let mut b = good.clone();
        let e1 = HEADER_LEN + ENTRY_LEN;
        b[e1 + 56..e1 + 64].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(Pack::open(&b).err(), Some(Error::BadSpan));
        // A misaligned offset.
        let mut b = good.clone();
        let off = u64_at(&b, e1 + 48) + 1;
        b[e1 + 48..e1 + 56].copy_from_slice(&off.to_le_bytes());
        assert_eq!(Pack::open(&b).err(), Some(Error::BadSpan));
        // An offset inside the table.
        let mut b = good.clone();
        b[e1 + 48..e1 + 56].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(Pack::open(&b).err(), Some(Error::BadSpan));
        // A name with a slash, and garbage after the NUL.
        let mut b = good.clone();
        b[HEADER_LEN + 4] = b'/';
        assert_eq!(Pack::open(&b).err(), Some(Error::BadName));
        let mut b = good.clone();
        b[HEADER_LEN + 40] = b'x';
        assert_eq!(Pack::open(&b).err(), Some(Error::BadName));
        // A duplicate.
        let mut b = good.clone();
        let e2 = HEADER_LEN + 2 * ENTRY_LEN;
        let first: Vec<u8> = b[e1..e1 + NAME_LEN].to_vec();
        b[e2..e2 + NAME_LEN].copy_from_slice(&first);
        assert_eq!(Pack::open(&b).err(), Some(Error::DuplicateName));
        // Truncated below total_len.
        assert_eq!(Pack::open(&good[..good.len() - 1]).err(), Some(Error::Short));
    }

    #[test]
    fn writer_refuses_bad_names() {
        assert_eq!(write(&[("a/b", b"")]).err(), Some(Error::BadName));
        assert_eq!(write(&[("a", b""), ("a", b"")]).err(), Some(Error::DuplicateName));
    }
}
