//! The record layouts — musl 1.2.5's own shapes, frozen as
//! `repr(C)` rows so a C program linking this library can trust the
//! byte-for-byte layouts (verified against the tarball:
//! arch/x86_64/bits/stat.h and arch/generic/bits/dirent.h).

use crate::vfs::{AttrRow, NodeStat};

/// `struct stat` — musl's x86-64 shape, 144 bytes exactly:
/// `st_dev` u64, `st_ino` u64, `st_nlink` u64, `st_mode` u32,
/// `st_uid` u32, `st_gid` u32, `__pad0` u32, `st_rdev` u64,
/// `st_size` i64, `st_blksize` i64, `st_blocks` i64, then the three
/// `struct timespec` (16 bytes each on x86-64), then `__unused[3]`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub __pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    /// Last access (the server carries no atime — mtime's own word).
    pub st_atim: Timespec,
    /// Last mutation.
    pub st_mtim: Timespec,
    /// Last metadata change (the server's mtime again — ctime and
    /// mtime share the mutation clock this v1).
    pub st_ctim: Timespec,
    pub __unused: [i64; 3],
}

/// `struct timespec` — musl x86-64: `tv_sec` i64, `tv_nsec` i64.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// `S_IFMT` — the kind mask (musl: 0xF000).
pub const S_IFMT: u32 = 0xF000;
/// Regular file (musl: 0o100000; the C world's `S_IFREG`).
pub const S_IFREG: u32 = 0x8000;
/// Directory (musl: 0o040000).
pub const S_IFDIR: u32 = 0x4000;
/// Symbolic link (musl: 0o120000).
pub const S_IFLNK: u32 = 0xA000;
/// Character device (musl: 0o020000) — the `/dev` planes' own kind.
pub const S_IFCHR: u32 = 0x2000;
/// Block device (musl: 0o060000).
pub const S_IFBLK: u32 = 0x6000;
/// FIFO (musl: 0o010000) — the pipe plane's own kind.
pub const S_IFIFO: u32 = 0x1000;
/// Socket (musl: 0o140000) — the datagram plane's own kind.
pub const S_IFSOCK: u32 = 0xC000;
/// The permission plane's honest word: the server models rights on
/// the SESSION (the mint's own grant), not the inode — every node
/// reports 0777, and `EACCES` stays the session's refusal, never a
/// mode bit's (docs/POSIX.md §4).
pub const MODE_PERMS: u32 = 0o777;

// -- the mode_t bits row (musl's own words, the v4 attribute plane) --

/// `S_ISUID` (musl 0o4000): the set-uid bit SETATTR can set and
/// stat can report.
pub const S_ISUID: u32 = 0o4000;
/// `S_ISGID` (musl 0o2000).
pub const S_ISGID: u32 = 0o2000;
/// `S_ISVTX` (musl 0o1000): the sticky bit.
pub const S_ISVTX: u32 = 0o1000;
/// `S_IRWXU` (musl 0o700).
pub const S_IRWXU: u32 = 0o700;
pub const S_IRUSR: u32 = 0o400;
pub const S_IWUSR: u32 = 0o200;
pub const S_IXUSR: u32 = 0o100;
/// `S_IRWXG` (musl 0o70).
pub const S_IRWXG: u32 = 0o70;
pub const S_IRGRP: u32 = 0o40;
pub const S_IWGRP: u32 = 0o20;
pub const S_IXGRP: u32 = 0o10;
/// `S_IRWXO` (musl 0o7).
pub const S_IRWXO: u32 = 0o7;
pub const S_IROTH: u32 = 0o4;
pub const S_IWOTH: u32 = 0o2;
pub const S_IXOTH: u32 = 0o1;

/// `UTIME_OMIT` (musl (1<<30)-2): a times row's nsec word that leaves
/// its field untouched ([`crate::api::Posix::utimensat`]).
pub const UTIME_OMIT: i64 = (1 << 30) - 2;
/// `UTIME_NOW` (musl (1<<30)-1): the field stamps the current time.
pub const UTIME_NOW: i64 = (1 << 30) - 1;

/// `XATTR_CREATE` (musl 1): setxattr's create-only flag.
pub const XATTR_CREATE: i32 = 1;
/// `XATTR_REPLACE` (musl 2): setxattr's replace-only flag.
pub const XATTR_REPLACE: i32 = 2;

impl Stat {
    /// The zero row (the caller's `stat` buffer's born state).
    pub const fn zeroed() -> Self {
        Stat {
            st_dev: 0,
            st_ino: 0,
            st_nlink: 0,
            st_mode: 0,
            st_uid: 0,
            st_gid: 0,
            __pad0: 0,
            st_rdev: 0,
            st_size: 0,
            st_blksize: 0,
            st_blocks: 0,
            st_atim: Timespec { tv_sec: 0, tv_nsec: 0 },
            st_mtim: Timespec { tv_sec: 0, tv_nsec: 0 },
            st_ctim: Timespec { tv_sec: 0, tv_nsec: 0 },
            __unused: [0; 3],
        }
    }

    /// The server's record onto the C row: the kind's `S_IF*` bits,
    /// the ident's first 8 bytes as `st_ino`, the byte size, the
    /// page-sized `st_blksize`, the 512-byte block count, the
    /// mutation clock in all three time words.
    pub fn from_node(st: &NodeStat) -> Self {
        let kind_bits = match st.kind {
            fs::FS_KIND_DIR => S_IFDIR,
            fs::FS_KIND_SYMLINK => S_IFLNK,
            // The synthetic planes' own rows (devfs's char/block
            // words — see `devfs::NODE_CHAR`).
            3 => S_IFCHR,
            4 => S_IFBLK,
            _ => S_IFREG,
        };
        let ms = st.mtime_ms as i64;
        let (sec, nsec) = (ms / 1000, (ms % 1000) * 1_000_000);
        let ts = Timespec { tv_sec: sec, tv_nsec: nsec };
        Stat {
            st_dev: 0,
            st_ino: st.ino,
            st_nlink: 1,
            st_mode: kind_bits | MODE_PERMS,
            st_uid: 0,
            st_gid: 0,
            __pad0: 0,
            st_rdev: 0,
            st_size: st.size as i64,
            st_blksize: fs::FS_PAGE_SIZE as i64,
            st_blocks: st.size.div_ceil(512) as i64,
            st_atim: ts,
            st_mtim: ts,
            st_ctim: ts,
            __unused: [0; 3],
        }
    }

    /// The full v4 row onto the C record (the attribute plane's own
    /// mapping): mode's whole word (kind bits + perms + set-uid/gid/
    /// sticky), uid/gid, the real nlink, the three times as their own
    /// words, the 512-byte block count. The client's `st_dev` and
    /// `st_rdev` stay zero (no device plane on the FS row — the
    /// synthetic planes' own rows answer those).
    pub fn from_row(row: &AttrRow) -> Self {
        Stat {
            st_dev: 0,
            st_ino: row.ino,
            st_nlink: row.nlink,
            st_mode: row.mode as u32,
            st_uid: row.uid as u32,
            st_gid: row.gid as u32,
            __pad0: 0,
            st_rdev: 0,
            st_size: row.size as i64,
            st_blksize: fs::FS_PAGE_SIZE as i64,
            st_blocks: row.size.div_ceil(512) as i64,
            st_atim: Timespec { tv_sec: row.atime_sec as i64, tv_nsec: row.atime_nsec as i64 },
            st_mtim: Timespec { tv_sec: row.mtime_sec as i64, tv_nsec: row.mtime_nsec as i64 },
            st_ctim: Timespec { tv_sec: row.ctime_sec as i64, tv_nsec: row.ctime_nsec as i64 },
            __unused: [0; 3],
        }
    }

    /// The synthetic plane's row (a char device, a block node, a
    /// proc file, a pipe, a socket): the kind bits the caller names,
    /// the identity and size words the caller owns, `st_rdev` the
    /// device word (the ECAM id for `/dev` nodes).
    pub fn from_synth(kind_bits: u32, ino: u64, rdev: u64, size: u64) -> Self {
        let mut st = Self::zeroed();
        st.st_ino = ino;
        st.st_nlink = if kind_bits == S_IFDIR { 2 } else { 1 };
        st.st_mode = kind_bits | MODE_PERMS;
        st.st_rdev = rdev;
        st.st_size = size as i64;
        st.st_blksize = fs::FS_PAGE_SIZE as i64;
        st.st_blocks = size.div_ceil(512) as i64;
        st
    }

    /// The console/stdin plane's own row (`fstat` on the stdio trio:
    /// a character device the POSIX tools expect).
    pub fn from_char(ino: u64, rdev: u64) -> Self {
        Self::from_synth(S_IFCHR, ino, rdev, 0)
    }
}

/// `struct dirent` — musl's generic shape: `d_ino` u64, `d_off` u64,
/// `d_reclen` u16, `d_type` u8, `d_name[256]`. The records a
/// `getdents`-shaped buffer carries are the PACKED form (`d_reclen`
/// apart, the name inside), which [`pack_dirent`] writes and
/// [`DirentIter`] walks.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Dirent {
    pub d_ino: u64,
    pub d_off: u64,
    pub d_reclen: u16,
    pub d_type: u8,
    pub d_name: [u8; 256],
}

/// The `DT_*` row (musl: `DT_UNKNOWN` 0, `DT_DIR` 4, `DT_REG` 8,
/// `DT_LNK` 10).
pub const DT_UNKNOWN: u8 = 0;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
/// FIFO (`DT_FIFO`, musl 1) — the pipe plane's own dirent word.
pub const DT_FIFO: u8 = 1;
/// Character device (`DT_CHR`, musl 2) — the /dev planes' own word.
pub const DT_CHR: u8 = 2;
/// Block device (`DT_BLK`, musl 6).
pub const DT_BLK: u8 = 6;
/// Socket (`DT_SOCK`, musl 12) — the datagram plane's own word.
pub const DT_SOCK: u8 = 12;

/// The name's offset inside the packed record (`d_ino` + `d_off` +
/// `d_reclen` + `d_type` = 19 bytes on the generic shape).
pub const DIRENT_NAME_OFF: usize = 19;

/// The packed record's length for a name of `name_len` bytes (musl's
/// `dirent` sizing: `offsetof(d_name) + name_len + 1` padded to the
/// 8-byte alignment — `__dirent`'s own rule).
pub fn dirent_reclen(name_len: usize) -> usize {
    (DIRENT_NAME_OFF + name_len + 1 + 7) & !7
}

/// The FS kind byte onto the `DT_*` row.
pub fn dirent_type(kind: u8) -> u8 {
    match kind {
        fs::FS_KIND_DIR => DT_DIR,
        fs::FS_KIND_SYMLINK => DT_LNK,
        fs::FS_KIND_FILE => DT_REG,
        3 => DT_CHR, // NODE_CHAR
        4 => DT_BLK, // NODE_BLOCK
        _ => DT_UNKNOWN,
    }
}

/// Writes one packed record at `pos` (the name NUL-terminated inside
/// its slot); `Some(total)` on success — `None` when the name cannot
/// fit its budget or the buffer cannot hold the record.
pub fn pack_dirent(buf: &mut [u8], pos: usize, ino: u64, off: u64, kind: u8, name: &[u8]) -> Option<usize> {
    if name.is_empty() || name.len() > 255 || name.contains(&0) {
        return None;
    }
    let total = dirent_reclen(name.len());
    if pos + total > buf.len() {
        return None;
    }
    let rec = &mut buf[pos..pos + total];
    rec.fill(0);
    rec[..8].copy_from_slice(&ino.to_le_bytes());
    rec[8..16].copy_from_slice(&off.to_le_bytes());
    rec[16..18].copy_from_slice(&(total as u16).to_le_bytes());
    rec[18] = dirent_type(kind);
    rec[DIRENT_NAME_OFF..DIRENT_NAME_OFF + name.len()].copy_from_slice(name);
    rec[DIRENT_NAME_OFF + name.len()] = 0;
    Some(total)
}

/// Walks a packed-records buffer (the `getdents` shape): every
/// record's `(name, kind, cookie)` — the iterator a caller of
/// `posix_getdents` would walk itself, exposed here for the tests and
/// the Rust surface.
pub struct DirentIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DirentIter<'a> {
    /// Walks from the head.
    pub fn new(buf: &'a [u8]) -> Self {
        DirentIter { buf, pos: 0 }
    }
}

impl<'a> Iterator for DirentIter<'a> {
    type Item = (&'a str, u8, u64);

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos + DIRENT_NAME_OFF >= self.buf.len() {
            return None;
        }
        let rec = &self.buf[self.pos..];
        let reclen = u16::from_le_bytes([rec[16], rec[17]]) as usize;
        if reclen < DIRENT_NAME_OFF + 1 || self.pos + reclen > self.buf.len() {
            return None;
        }
        let kind = rec[18];
        let off = u64::from_le_bytes(rec[8..16].try_into().ok()?);
        let name_end = rec[DIRENT_NAME_OFF..reclen].iter().position(|&b| b == 0)?;
        let name = core::str::from_utf8(&rec[DIRENT_NAME_OFF..DIRENT_NAME_OFF + name_end]).ok()?;
        self.pos += reclen;
        Some((name, kind, off))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// The musl layouts, frozen: 144 bytes of `struct stat`, 280 of
    /// `struct dirent` (the fixed 24 + the name budget's 256).
    #[test]
    fn the_layouts_are_musls_own_shapes() {
        assert_eq!(core::mem::size_of::<Stat>(), 144);
        assert_eq!(core::mem::size_of::<Timespec>(), 16);
        assert_eq!(core::mem::size_of::<Dirent>(), 280);
        // The fixed half's offsets (the packed record's head).
        assert_eq!(DIRENT_NAME_OFF, 19);
        // musl's S_IF* bits.
        assert_eq!(S_IFREG, 0x8000);
        assert_eq!(S_IFDIR, 0x4000);
        assert_eq!(S_IFLNK, 0xA000);
        // musl's reclen formula: a 1-char name packs to 24 bytes.
        assert_eq!(dirent_reclen(1), 24);
        assert_eq!(dirent_reclen(12), 32);
    }

    /// The record mapping: kind → mode bits, mtime → the three time
    /// words, size → st_size/st_blocks.
    #[test]
    fn the_record_maps_the_server_row() {
        let st = Stat::from_node(&NodeStat {
            kind: fs::FS_KIND_FILE,
            size: 1025,
            mtime_ms: 1_234_567,
            ino: 7,
        });
        assert_eq!(st.st_mode, S_IFREG | MODE_PERMS);
        assert_eq!(st.st_size, 1025);
        assert_eq!(st.st_blocks, 3);
        assert_eq!(st.st_ino, 7);
        assert_eq!(st.st_nlink, 1);
        assert_eq!(st.st_mtim.tv_sec, 1234);
        assert_eq!(st.st_mtim.tv_nsec, 567_000_000);
        let d = Stat::from_node(&NodeStat { kind: fs::FS_KIND_DIR, size: 3, mtime_ms: 0, ino: 1 });
        assert_eq!(d.st_mode, S_IFDIR | MODE_PERMS);
    }

    /// The v4 row's mapping: the mode word whole, the three times
    /// distinct, the real nlink, the uid/gid words.
    #[test]
    fn the_full_row_maps_the_attribute_plane() {
        let row = AttrRow {
            mode: 0x8000 | 0o644 | S_ISVTX as u64,
            uid: 1000,
            gid: 1000,
            nlink: 3,
            atime_sec: 1,
            atime_nsec: 2,
            mtime_sec: 3,
            mtime_nsec: 4,
            ctime_sec: 5,
            ctime_nsec: 6,
            size: 513,
            ino: 9,
        };
        let st = Stat::from_row(&row);
        assert_eq!(st.st_mode, 0x8000 | 0o644 | 0o1000);
        assert_eq!(st.st_uid, 1000);
        assert_eq!(st.st_gid, 1000);
        assert_eq!(st.st_nlink, 3);
        assert_eq!(st.st_ino, 9);
        assert_eq!(st.st_blocks, 2);
        assert_eq!((st.st_atim.tv_sec, st.st_atim.tv_nsec), (1, 2));
        assert_eq!((st.st_mtim.tv_sec, st.st_mtim.tv_nsec), (3, 4));
        assert_eq!((st.st_ctim.tv_sec, st.st_ctim.tv_nsec), (5, 6));
        // The mode bits row pins musl's own words.
        assert_eq!(S_ISUID, 0o4000);
        assert_eq!(S_ISGID, 0o2000);
        assert_eq!(S_ISVTX, 0o1000);
        assert_eq!(S_IRWXU, 0o700);
        assert_eq!(S_IRWXG, 0o70);
        assert_eq!(S_IRWXO, 0o7);
        assert_eq!(UTIME_OMIT, (1 << 30) - 2);
        assert_eq!(UTIME_NOW, (1 << 30) - 1);
    }

    /// The packed dirent records: round-trip through the iterator.
    #[test]
    fn packed_dirents_round_trip() {
        let mut buf = [0u8; 128];
        let a = pack_dirent(&mut buf, 0, 1, 100, fs::FS_KIND_DIR, b"etc").unwrap();
        let b = pack_dirent(&mut buf, a, 2, 200, fs::FS_KIND_FILE, b"a").unwrap();
        assert_eq!(a, 24);
        let items: Vec<_> = DirentIter::new(&buf[..a + b]).collect();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].0, "etc");
        assert_eq!(items[0].1, DT_DIR);
        assert_eq!(items[0].2, 100);
        assert_eq!(items[1].0, "a");
        assert_eq!(items[1].1, DT_REG);
        // A refusal: the empty name, the over-long name, the short buf.
        assert!(pack_dirent(&mut buf, 0, 1, 0, 0, b"").is_none());
        assert!(pack_dirent(&mut buf, 0, 1, 0, 0, &[b'x'; 256]).is_none());
        assert!(pack_dirent(&mut [0u8; 8], 0, 1, 0, 0, b"name").is_none());
    }
}
