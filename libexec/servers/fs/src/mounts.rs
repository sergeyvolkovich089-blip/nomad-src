//! Root filesystem mount table, stored in `//system/configs/fs.db`.
//!
//! NMNT v1 is a byte stream. Its header is magic "NMNT", a little-endian
//! u16 version, and a little-endian u16 row count. Each row stores three
//! little-endian u16 byte lengths, then the UTF-8 mount point, provider name,
//! and directory path inside that provider, in that order.

use alloc::vec::Vec;

pub const PATH: &str = "/system/configs/fs.db";
pub const MAX_BYTES: usize = 64 * 1024;
const MAX_ROWS: usize = 128;
const MAGIC: &[u8; 4] = b"NMNT";
const VERSION: u16 = 1;

// Boot modules may supply their own fs.db. These are the stock root files.
pub const SCRATCH: &[u8] = b"NMNT\x01\x00\x01\x00\x04\x00\x05\x00\x01\x00/tmpramfs/";
pub const DISK: &[u8] = b"NMNT\x01\x00\x01\x00\x02\x00\x04\x00\x01\x00/vhlfs/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mount<'a> {
    pub point: &'a str,
    pub provider: &'a str,
    pub root: &'a str,
}

fn valid_path(path: &str) -> bool {
    path.len() < fs::FS_TARGET_MAX
        && path
            .strip_prefix('/')
            .is_some_and(|suffix| suffix.is_empty() || suffix.split('/').all(fs::valid_component))
}

fn validate(rows: &[Mount<'_>]) -> Result<(), &'static str> {
    if rows.len() > MAX_ROWS {
        return Err("too many mount entries");
    }
    for (index, row) in rows.iter().enumerate() {
        if row.point == "/" || !valid_path(row.point) || !valid_path(row.root) {
            return Err("mount point and provider root must be canonical absolute paths");
        }
        if PATH
            .strip_prefix(row.point)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        {
            return Err("mount point shadows the mount table");
        }
        if row.provider.is_empty()
            || row.provider.len() > 32
            || !row
                .provider
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("invalid provider name");
        }
        if rows[..index].iter().any(|prior| prior.point == row.point) {
            return Err("duplicate mount point");
        }
    }
    Ok(())
}

fn take_u16(bytes: &mut &[u8]) -> Result<usize, &'static str> {
    let (word, rest) = bytes
        .split_first_chunk::<2>()
        .ok_or("truncated mount table")?;
    *bytes = rest;
    Ok(u16::from_le_bytes(*word) as usize)
}

fn take_str<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a str, &'static str> {
    let (value, rest) = bytes.split_at_checked(len).ok_or("truncated mount table")?;
    *bytes = rest;
    core::str::from_utf8(value).map_err(|_| "invalid UTF-8 in mount table")
}

pub fn decode(bytes: &[u8]) -> Result<Vec<Mount<'_>>, &'static str> {
    if bytes.len() > MAX_BYTES {
        return Err("mount table too large");
    }
    let mut bytes = bytes
        .strip_prefix(MAGIC)
        .ok_or("invalid mount table magic")?;
    if take_u16(&mut bytes)? != VERSION as usize {
        return Err("unsupported mount table version");
    }
    let count = take_u16(&mut bytes)?;
    if count > MAX_ROWS {
        return Err("too many mount entries");
    }
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        let point_len = take_u16(&mut bytes)?;
        let provider_len = take_u16(&mut bytes)?;
        let root_len = take_u16(&mut bytes)?;
        rows.push(Mount {
            point: take_str(&mut bytes, point_len)?,
            provider: take_str(&mut bytes, provider_len)?,
            root: take_str(&mut bytes, root_len)?,
        });
    }
    if !bytes.is_empty() {
        return Err("trailing bytes in mount table");
    }
    validate(&rows)?;
    Ok(rows)
}

pub fn encode(rows: &[Mount<'_>]) -> Result<Vec<u8>, &'static str> {
    validate(rows)?;
    let len = 8 + rows
        .iter()
        .map(|row| 6 + row.point.len() + row.provider.len() + row.root.len())
        .sum::<usize>();
    if len > MAX_BYTES {
        return Err("mount table too large");
    }
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&VERSION.to_le_bytes());
    bytes.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    for row in rows {
        let fields = [row.point, row.provider, row.root];
        for field in fields {
            bytes.extend_from_slice(&(field.len() as u16).to_le_bytes());
        }
        for field in fields {
            bytes.extend_from_slice(field.as_bytes());
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_tables_match_the_codec() {
        for (bytes, point, provider) in [(SCRATCH, "/tmp", "ramfs"), (DISK, "/v", "hlfs")] {
            let expected = [Mount {
                point,
                provider,
                root: "/",
            }];
            assert_eq!(decode(bytes).unwrap(), expected);
            assert_eq!(encode(&expected).unwrap(), bytes);
            for len in 0..bytes.len() {
                assert!(decode(&bytes[..len]).is_err());
            }
        }
    }

    #[test]
    fn rejects_ambiguous_or_invalid_mounts() {
        let mount = Mount {
            point: "/apps",
            provider: "ramfs",
            root: "/",
        };
        assert!(encode(&[mount, mount]).is_err());
        for point in ["/", "//apps", "/apps/..", "/apps/", "/system/configs"] {
            assert!(encode(&[Mount { point, ..mount }]).is_err());
        }
        let mut bytes = encode(&[mount]).unwrap();
        bytes.push(0);
        assert!(decode(&bytes).is_err());
    }
}
