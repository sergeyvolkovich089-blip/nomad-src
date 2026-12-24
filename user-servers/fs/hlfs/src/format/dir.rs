//! Каталоги (§4.7): resident-записи в голове и листовые узлы `HLD1`.
//! Хеш имени — SipHash-1-3 с ключом = UUID тома.

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::sip::siphash13;
use alloc::string::String;
use alloc::vec::Vec;
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};

/// Запись каталога: hash:u64, oid:u64, kind:u8, name_len:u8, имя.
#[derive(Debug, Clone, PartialEq)]
pub struct DirEntryRec {
    pub hash: u64,
    pub oid: u64,
    pub kind: u8,
    pub name: Vec<u8>,
}

pub(crate) struct DirEntryRef<'a> {
    pub(crate) hash: u64,
    pub(crate) oid: u64,
    kind: u8,
    pub(crate) name: &'a [u8],
}

impl DirEntryRef<'_> {
    pub(crate) fn packed_len(&self) -> usize {
        18 + self.name.len()
    }

    pub(crate) fn into_owned(self) -> DirEntryRec {
        DirEntryRec {
            hash: self.hash,
            oid: self.oid,
            kind: self.kind,
            name: self.name.to_vec(),
        }
    }
}

impl DirEntryRec {
    /// Проверка имени (§4.6/§4.7): ≤ 255 байт, без `;`, `/`, NUL.
    pub fn validate_name(name: &[u8]) -> HlfsResult<()> {
        if name.is_empty() {
            return Err(HlfsError::Inval("empty name".into()));
        }
        if name.len() > MAX_NAME {
            return Err(HlfsError::Inval(alloc::format!(
                "name too long: {} > {MAX_NAME}",
                name.len()
            )));
        }
        for &b in name {
            if b == b';' || b == b'/' || b == 0 {
                return Err(HlfsError::Inval("name contains ';' '/' or NUL".into()));
            }
        }
        Ok(())
    }

    pub fn new(oid: u64, kind: u8, name: &[u8], volume_uuid: &[u8; 16]) -> HlfsResult<DirEntryRec> {
        Self::validate_name(name)?;
        Ok(DirEntryRec {
            hash: siphash13(volume_uuid, name),
            oid,
            kind,
            name: Vec::from(name),
        })
    }

    pub(crate) fn packed_len(&self) -> usize {
        18 + self.name.len()
    }

    fn pack(&self, out: &mut Vec<u8>) {
        let mut b = [0u8; 18];
        put_u64(&mut b, 0, self.hash);
        put_u64(&mut b, 8, self.oid);
        b[16] = self.kind;
        b[17] = self.name.len() as u8;
        out.extend_from_slice(&b);
        out.extend_from_slice(&self.name);
    }

    fn parse(buf: &[u8]) -> HlfsResult<(DirEntryRef<'_>, usize)> {
        if buf.len() < 18 {
            return Err(HlfsError::Corrupt("dir entry: truncated".into()));
        }
        let kind = buf[16];
        if kind as u16 != KIND_FILE && kind as u16 != KIND_DIR {
            return Err(HlfsError::Corrupt(alloc::format!(
                "dir entry: kind {kind}"
            )));
        }
        let nlen = buf[17] as usize;
        if nlen == 0 || buf.len() < 18 + nlen {
            return Err(HlfsError::Corrupt("dir entry: name length".into()));
        }
        let name = &buf[18..18 + nlen];
        Self::validate_name(name)?;
        Ok((
            DirEntryRef {
                hash: get_u64(buf, 0),
                oid: get_u64(buf, 8),
                kind,
                name,
            },
            18 + nlen,
        ))
    }
}

/// Resident-каталог в голове: [count:u16][entries...].
pub fn pack_resident(entries: &[DirEntryRec], area: &mut [u8; RESIDENT_MAX]) -> HlfsResult<()> {
    let mut out = Vec::new();
    for e in entries {
        e.pack(&mut out);
    }
    if out.len() + 2 > area.len() {
        return Err(HlfsError::Inval(alloc::format!(
            "resident dir overflow: {} bytes",
            out.len() + 2
        )));
    }
    area.fill(0);
    put_u16(area, 0, entries.len() as u16);
    area[2..2 + out.len()].copy_from_slice(&out);
    Ok(())
}

pub fn parse_resident(area: &[u8; RESIDENT_MAX]) -> HlfsResult<Vec<DirEntryRec>> {
    let mut out = Vec::new();
    visit_resident(area, |entry| out.push(entry.into_owned()))?;
    Ok(out)
}

pub(crate) fn visit_resident(
    area: &[u8; RESIDENT_MAX],
    visit: impl FnMut(DirEntryRef<'_>),
) -> HlfsResult<()> {
    visit_entries(&area[2..], get_u16(area, 0) as usize, visit)
}

fn visit_entries(
    mut bytes: &[u8],
    count: usize,
    mut visit: impl FnMut(DirEntryRef<'_>),
) -> HlfsResult<()> {
    let mut prev_hash = 0;
    for _ in 0..count {
        let (entry, used) = DirEntryRec::parse(bytes)?;
        if entry.hash < prev_hash {
            return Err(HlfsError::Corrupt("dir: not sorted by hash".into()));
        }
        prev_hash = entry.hash;
        visit(entry);
        bytes = &bytes[used..];
    }
    Ok(())
}

/// Листовой узел каталога HLD1 (§4.7).
pub const HLD_OFF_SELF: usize = 8;
pub const HLD_OFF_NEXT: usize = 16;
pub const HLD_OFF_COUNT: usize = 24;
pub const HLD_OFF_LEVEL: usize = 26;
/// Байт под записи в листе.
pub const HLD_ROOM: usize = BLK - 4 - 32;

#[derive(Debug)]
pub struct Hld1Leaf {
    pub self_lba: u64,
    pub next_lba: u64,
    pub entries: Vec<DirEntryRec>,
}

impl Hld1Leaf {
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLD1);
        put_u16(buf, 4, FMT);
        put_u16(buf, 6, KIND_NODE_LEAF);
        put_u64(buf, HLD_OFF_SELF, self.self_lba);
        put_u64(buf, HLD_OFF_NEXT, self.next_lba);
        put_u32(buf, HLD_OFF_COUNT, self.entries.len() as u32);
        buf[HLD_OFF_LEVEL] = 0;
        let mut pos = 32usize;
        for e in &self.entries {
            let mut eb = Vec::new();
            e.pack(&mut eb);
            buf[pos..pos + eb.len()].copy_from_slice(&eb);
            pos += eb.len();
        }
        seal_crc(buf);
    }

    pub fn parse(buf: &[u8; BLK], at_lba: u64) -> HlfsResult<Hld1Leaf> {
        let mut entries = Vec::new();
        let next_lba = Self::visit(buf, at_lba, |entry| entries.push(entry.into_owned()))?;
        Ok(Hld1Leaf {
            self_lba: at_lba,
            next_lba,
            entries,
        })
    }

    pub(crate) fn visit(
        buf: &[u8; BLK],
        at_lba: u64,
        visit: impl FnMut(DirEntryRef<'_>),
    ) -> HlfsResult<u64> {
        if get_u32(buf, 0) != MAGIC_HLD1 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLD1 @{at_lba}: bad magic"
            )));
        }
        if get_u16(buf, 4) != FMT {
            return Err(HlfsError::Corrupt("HLD1: fmt".into()));
        }
        if get_u16(buf, 6) != KIND_NODE_LEAF {
            return Err(HlfsError::Corrupt("HLD1: kind (internal — M2)".into()));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLD1 @{at_lba}: CRC"
            )));
        }
        if get_u64(buf, HLD_OFF_SELF) != at_lba {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLD1 @{at_lba}: self_lba mismatch"
            )));
        }
        check_zero(&buf[27..32], "HLD1 rsv")?;
        let count = get_u32(buf, HLD_OFF_COUNT) as usize;
        visit_entries(&buf[32..BLK - 4], count, visit)?;
        Ok(get_u64(buf, HLD_OFF_NEXT))
    }
}

/// Имя записи в строку (для утилит).
pub fn name_to_string(e: &DirEntryRec) -> String {
    String::from_utf8_lossy(&e.name).into_owned()
}
