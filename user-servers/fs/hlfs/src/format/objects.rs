//! Таблица объектов: B+tree «OID → LBA головы» (§4.3). M0 — листовой
//! уровень `HLT1` с цепочкой. Запись — 24 байта; слот мини-головы в блоке
//! HLP1 — отдельный байт (0.5). В записях 0.4 он жил в младших битах LBA,
//! отчего головы стояли по одной на 16 блоков: такая запись читается, а
//! при следующей правке пишется по-новому.

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use alloc::vec::Vec;

pub const OBJE_LEN: usize = 24;
pub const OBJE_OFF_OID: usize = 0;
pub const OBJE_OFF_LBA: usize = 8;
pub const OBJE_OFF_GEN: usize = 16;
pub const OBJE_OFF_KIND: usize = 20;
/// 0 — запись 0.4 (слот в младших 4 битах LBA), иначе слот + 1.
pub const OBJE_OFF_SLOT: usize = 21;

/// Запись таблицы объектов.
#[derive(Debug, Clone, PartialEq)]
pub struct ObjEntry {
    pub oid: u64,
    /// Блок головы.
    pub lba: u64,
    /// Слот мини-головы в блоке (у полной — 0).
    pub slot: u8,
    pub gen: u32,
    /// 1 = FILE, 2 = DIR, 3 = DYING: файл без имени, чьи блоки ещё
    /// освобождаются (0.6, §4.3).
    pub kind: u8,
    /// Удаление какой-то версии начато и не кончено (0.6, §4.6): старший
    /// бит байта `kind`.
    pub dropping: bool,
}

/// Байт вида на диске и в журнале.
const DROPPING: u8 = 1 << 7;

impl ObjEntry {
    pub(crate) fn kind_byte(&self) -> u8 {
        self.kind | if self.dropping { DROPPING } else { 0 }
    }

    /// (вид, `dropping`) из [`Self::kind_byte`].
    pub(crate) fn split_kind(byte: u8) -> (u8, bool) {
        (byte & !DROPPING, byte & DROPPING != 0)
    }

    pub fn pack(&self, buf: &mut [u8]) {
        put_u64(buf, OBJE_OFF_OID, self.oid);
        put_u64(buf, OBJE_OFF_LBA, self.lba);
        put_u32(buf, OBJE_OFF_GEN, self.gen);
        buf[OBJE_OFF_KIND] = self.kind_byte();
        buf[OBJE_OFF_SLOT] = self.slot + 1;
        buf[22..24].fill(0);
    }

    pub fn parse(buf: &[u8]) -> HlfsResult<ObjEntry> {
        if buf[22..24].iter().any(|&x| x != 0) {
            return Err(HlfsError::Corrupt("obj entry: reserved".into()));
        }
        let (kind, dropping) = Self::split_kind(buf[OBJE_OFF_KIND]);
        if !(KIND_FILE..=KIND_DYING).contains(&kind.into()) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "obj entry: kind {kind}"
            )));
        }
        let raw = get_u64(buf, OBJE_OFF_LBA);
        let (lba, slot) = match buf[OBJE_OFF_SLOT] {
            0 => (raw & !0xF, (raw & 0xF) as u8),
            n => (raw, n - 1),
        };
        if slot as usize >= HLP1_SLOTS {
            return Err(HlfsError::Corrupt(alloc::format!("obj entry: slot {slot}")));
        }
        Ok(ObjEntry {
            oid: get_u64(buf, OBJE_OFF_OID),
            lba,
            slot,
            gen: get_u32(buf, OBJE_OFF_GEN),
            kind,
            dropping,
        })
    }
}

/// Листовой узел HLT1: цепочка через `next_lba`.
#[derive(Debug)]
pub struct Hlt1Leaf {
    pub self_lba: u64,
    pub next_lba: u64,
    pub entries: Vec<ObjEntry>,
}

impl Hlt1Leaf {
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLT1);
        put_u16(buf, 4, FMT);
        put_u16(buf, 6, KIND_NODE_LEAF);
        put_u64(buf, 8, self.self_lba);
        put_u64(buf, 16, self.next_lba);
        put_u32(buf, 24, self.entries.len() as u32);
        for (i, e) in self.entries.iter().enumerate() {
            let off = 32 + i * OBJE_LEN;
            let mut ebuf = [0u8; OBJE_LEN];
            e.pack(&mut ebuf);
            buf[off..off + OBJE_LEN].copy_from_slice(&ebuf);
        }
        seal_crc(buf);
    }

    pub fn parse(buf: &[u8; BLK], at_lba: u64) -> HlfsResult<Hlt1Leaf> {
        if get_u32(buf, 0) != MAGIC_HLT1 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLT1 @{at_lba}: bad magic"
            )));
        }
        if get_u16(buf, 4) != FMT {
            return Err(HlfsError::Corrupt("HLT1: fmt".into()));
        }
        if get_u16(buf, 6) != KIND_NODE_LEAF {
            return Err(HlfsError::Corrupt("HLT1: kind (internal — M2)".into()));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLT1 @{at_lba}: CRC"
            )));
        }
        if get_u64(buf, 8) != at_lba {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLT1 @{at_lba}: self_lba mismatch"
            )));
        }
        check_zero(&buf[26..32], "HLT1 rsv")?;
        let count = get_u32(buf, 24) as usize;
        if count > HLT1_ENTRIES {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLT1: count {count}"
            )));
        }
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let off = 32 + i * OBJE_LEN;
            entries.push(ObjEntry::parse(&buf[off..off + OBJE_LEN])?);
        }
        // fail-closed: записи строго по возрастанию OID (дубликат — отказ).
        for w in entries.windows(2) {
            if w[0].oid >= w[1].oid {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "HLT1 @{at_lba}: entries not sorted by oid"
                )));
            }
        }
        Ok(Hlt1Leaf {
            self_lba: at_lba,
            next_lba: get_u64(buf, 16),
            entries,
        })
    }
}
