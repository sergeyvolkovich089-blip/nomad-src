//! Кластеры данных (§4.4). M0 реализует групповые заголовки `HLG1`
//! (per-cluster длина, per-page CRC32C — recovery-on-read с гранулярностью
//! страницы) и разборщик полного кластера `HLC1` (с TLV; для fsck и M4/M5).

use crate::consts::*;
use crate::crc32c::crc32c;
use crate::err::{HlfsError, HlfsResult};
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use alloc::vec::Vec;

// ---- HLG1: групповой заголовок ----------------------------------------------

pub const GRP_OFF_OID: usize = 8;
pub const GRP_OFF_GEN: usize = 16;
pub const GRP_OFF_FLAGS: usize = 20;
pub const GRP_OFF_PAYLOAD_LBA: usize = 24;
pub const GRP_OFF_METHOD: usize = 32;
pub const GRP_OFF_COUNT: usize = 34;
pub const GRP_ENTRIES_OFF: usize = 42;
pub const GRPE_LEN: usize = 28;

pub const GRPE_OFF_LOGICAL: usize = 0;
pub const GRPE_OFF_LEN: usize = 8;
pub const GRPE_OFF_LBA: usize = 12;
pub const GRPE_OFF_PREV_VER: usize = 20;
pub const GRPE_OFF_FLAGS: usize = 24;

/// Методы компрессии (§4.4): 0 = RAW; остальные зарезервированы v1.1.
pub const METHOD_RAW: u8 = 0;
pub const METHOD_LZ4: u8 = 1;

/// Запись кластера в группе: самоописание кластера без отдельного заголовка.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupEntry {
    /// Байтовое смещение кластера в потоке объекта.
    pub logical_off: u64,
    /// Payload кластера (байт).
    pub len: u32,
    /// В группе [`GRP_APART`] — где лежат страницы записи; в прочих —
    /// предыдущее воплощение (COW-цепочка; 0 = нет).
    pub lba: u64,
    pub prev_ver: u32,
    pub flags: u16,
}

/// Флаг группы: страницы лежат не подряд за заголовком, а там, куда
/// указывает каждая запись (0.6; биты 0–2 — COPIES, PARITY, DEDUP).
pub const GRP_APART: u32 = 1 << 3;

pub const GRPE_CACHED: u16 = 1 << 0;
pub const GRPE_UNWRITTEN: u16 = 1 << 1;
pub const GRPE_SHARED: u16 = 1 << 2;

impl GroupEntry {
    pub fn pages(&self) -> u64 {
        div_ceil(self.len as u64, BLK as u64)
    }

    fn pack(&self, buf: &mut [u8]) {
        put_u64(buf, GRPE_OFF_LOGICAL, self.logical_off);
        put_u32(buf, GRPE_OFF_LEN, self.len);
        put_u64(buf, GRPE_OFF_LBA, self.lba);
        put_u32(buf, GRPE_OFF_PREV_VER, self.prev_ver);
        put_u16(buf, GRPE_OFF_FLAGS, self.flags);
        put_u16(buf, 26, 0);
    }

    fn parse(buf: &[u8]) -> HlfsResult<GroupEntry> {
        if get_u16(buf, 26) != 0 {
            return Err(HlfsError::Corrupt("group entry: reserved".into()));
        }
        Ok(GroupEntry {
            logical_off: get_u64(buf, GRPE_OFF_LOGICAL),
            len: get_u32(buf, GRPE_OFF_LEN),
            lba: get_u64(buf, GRPE_OFF_LBA),
            prev_ver: get_u32(buf, GRPE_OFF_PREV_VER),
            flags: get_u16(buf, GRPE_OFF_FLAGS),
        })
    }
}

/// Разобранный групповой заголовок.
#[derive(Debug)]
pub struct Group {
    pub oid: u64,
    pub gen: u32,
    pub flags: u32,
    pub payload_lba: u64,
    pub method: u8,
    pub entries: Vec<GroupEntry>,
    /// CRC по каждой странице payload (§4.4).
    pub crcs: Vec<u32>,
}

impl Group {
    /// Число страниц payload всей группы (сумма по записям).
    pub fn total_pages(&self) -> u64 {
        self.entries.iter().map(|e| e.pages()).sum()
    }

    /// Суммарная длина payload (байт).
    pub fn total_len(&self) -> u64 {
        self.entries.iter().map(|e| e.len as u64).sum()
    }

    /// Страницы payload перед кластером `idx`.
    pub fn pages_before(&self, idx: usize) -> u64 {
        self.entries[..idx].iter().map(|e| e.pages()).sum()
    }

    /// Где лежат страницы записи, перед которой в группе `before` страниц.
    pub fn entry_lba(&self, entry: &GroupEntry, before: u64) -> u64 {
        if self.flags & GRP_APART != 0 { entry.lba } else { self.payload_lba + before }
    }

    /// Собрать блок группы + список страниц (для mkfs):
    /// возвращает (блок, число страниц payload).
    pub fn build(
        buf: &mut [u8; BLK],
        oid: u64,
        gen: u32,
        payload_lba: u64,
        entries: &[GroupEntry],
        method: u8,
        flags: u32,
    ) -> HlfsResult<u64> {
        let total_pages: u64 = entries.iter().map(|e| e.pages()).sum();
        let need = GRP_ENTRIES_OFF + entries.len() * GRPE_LEN + (total_pages as usize) * 4;
        if need > BLK - 4 {
            return Err(HlfsError::Inval(alloc::format!(
                "group too large: {need} bytes ({} entries, {total_pages} pages)",
                entries.len()
            )));
        }
        if entries.len() > u16::MAX as usize {
            return Err(HlfsError::Inval("group: entry count".into()));
        }
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLG1);
        put_u16(buf, 4, FMT);
        put_u16(buf, 6, KIND_DATA);
        put_u64(buf, GRP_OFF_OID, oid);
        put_u32(buf, GRP_OFF_GEN, gen);
        put_u32(buf, GRP_OFF_FLAGS, flags);
        put_u64(buf, GRP_OFF_PAYLOAD_LBA, payload_lba);
        buf[GRP_OFF_METHOD] = method;
        put_u32(buf, GRP_OFF_COUNT, entries.len() as u32);
        for (i, e) in entries.iter().enumerate() {
            let off = GRP_ENTRIES_OFF + i * GRPE_LEN;
            let mut ebuf = [0u8; GRPE_LEN];
            e.pack(&mut ebuf);
            buf[off..off + GRPE_LEN].copy_from_slice(&ebuf);
        }
        // Массив per-page CRC заполняется вызывающим (write_payload_page).
        seal_crc(buf);
        Ok(total_pages)
    }

    /// Записать CRC одной страницы в буфер блока (после записи самой
    /// страницы) и пересчитать CRC блока: массив — часть структуры.
    pub fn set_page_crc_in_buf(buf: &mut [u8; BLK], entry_count: usize, page_idx: u64, crc: u32) {
        let off = GRP_ENTRIES_OFF + entry_count * GRPE_LEN + page_idx as usize * 4;
        put_u32(buf, off, crc);
    }

    /// Запечатать заголовок, когда CRC всех страниц на месте.
    pub fn seal(buf: &mut [u8; BLK]) {
        seal_crc(buf);
    }

    /// Разобрать блок группы с самопроверкой: payload_lba == at_lba + 1,
    /// записи отсортированы, границы массива CRC, лимиты.
    pub fn parse(buf: &[u8; BLK], at_lba: u64, expect_oid: u64) -> HlfsResult<Group> {
        if get_u32(buf, 0) != MAGIC_HLG1 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "group @{at_lba}: bad magic"
            )));
        }
        if get_u16(buf, 4) != FMT {
            return Err(HlfsError::Corrupt("group: fmt".into()));
        }
        if get_u16(buf, 6) != KIND_DATA {
            return Err(HlfsError::Corrupt("group: kind".into()));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "group @{at_lba}: CRC mismatch"
            )));
        }
        // Граница ДО любой другой проверки содержимого (и до любого
        // распределения и среза): записи должны физически помещаться в
        // блок до массива CRC (сам CRC блока — последние 4 байта).
        // Без неё сырой count с диска (u32, CRC публичен) ронял сервер
        // двумя способами: with_capacity(4·10^9) — отказ аллокации, и
        // срез &buf[off..off+GRPE_LEN] мимо BLK — паника (крафтовый
        // диск, аудит 2026-11-14). Раньше граница стояла за проверками
        // резервов — а поле count лежит вплотную к rsv, и крафтовый
        // count задевал резерв: отказ шёл по «чужому» коду до
        // собственной границы. Сверка `entries.len() != ext.count` в
        // read_grouped приходила ещё позже.
        let count = get_u32(buf, GRP_OFF_COUNT) as usize;
        if GRP_ENTRIES_OFF + count * GRPE_LEN > BLK - 4 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "group @{at_lba}: entry count {count} overflows the block"
            )));
        }
        check_zero(&buf[33..34], "group rsv1")?;
        check_zero(&buf[36..42], "group rsv6")?;
        let oid = get_u64(buf, GRP_OFF_OID);
        if expect_oid != 0 && oid != expect_oid {
            return Err(HlfsError::Corrupt(alloc::format!(
                "group @{at_lba}: oid {oid} != expected {expect_oid}"
            )));
        }
        let payload_lba = get_u64(buf, GRP_OFF_PAYLOAD_LBA);
        if payload_lba != at_lba + 1 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "group @{at_lba}: payload_lba {payload_lba} != {}",
                at_lba + 1
            )));
        }
        let method = buf[GRP_OFF_METHOD];
        if method != METHOD_RAW {
            return Err(HlfsError::Corrupt(alloc::format!(
                "group @{at_lba}: method {method} not supported (v1.1)"
            )));
        }
        let flags = get_u32(buf, GRP_OFF_FLAGS);
        if flags & !GRP_APART != 0 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "group @{at_lba}: unknown flags {flags:#x}"
            )));
        }
        let count = get_u32(buf, GRP_OFF_COUNT) as usize;
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let off = GRP_ENTRIES_OFF + i * GRPE_LEN;
            entries.push(GroupEntry::parse(&buf[off..off + GRPE_LEN])?);
        }
        // fail-closed: записи по возрастанию logical_off, длина ≠ 0, лимит.
        for w in entries.windows(2) {
            if w[0].logical_off >= w[1].logical_off {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "group @{at_lba}: entries not sorted"
                )));
            }
        }
        for e in &entries {
            if e.len == 0 || e.len as u64 > MAX_FILE_BYTES {
                return Err(HlfsError::Corrupt("group entry: len".into()));
            }
            let unknown = e.flags & !(GRPE_CACHED | GRPE_UNWRITTEN | GRPE_SHARED);
            if unknown != 0 {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "group entry: flags {unknown:#x}"
                )));
            }
        }
        let total_pages: u64 = entries.iter().map(|e| e.pages()).sum();
        let crc_off = GRP_ENTRIES_OFF + count * GRPE_LEN;
        let crc_end = crc_off + total_pages as usize * 4;
        if crc_end > BLK - 4 {
            return Err(HlfsError::Corrupt("group: crc array overflows".into()));
        }
        let mut crcs = Vec::with_capacity(total_pages as usize);
        for i in 0..total_pages as usize {
            crcs.push(get_u32(buf, crc_off + i * 4));
        }
        Ok(Group {
            oid,
            gen: get_u32(buf, GRP_OFF_GEN),
            flags,
            payload_lba,
            method,
            entries,
            crcs,
        })
    }

    /// CRC ожидаемый для страницы `page_idx`.
    pub fn page_crc(&self, page_idx: u64) -> HlfsResult<u32> {
        self.crcs
            .get(page_idx as usize)
            .copied()
            .ok_or_else(|| HlfsError::Corrupt(alloc::format!("page {page_idx} beyond group")))
    }
}

/// Подсчёт CRC страницы payload: для неполной последней страницы — по её
/// фактической длине (§4.4).
pub fn page_crc_of(page: &[u8; BLK], len: usize) -> u32 {
    if len >= BLK {
        crc32c(page)
    } else {
        crc32c(&page[..len])
    }
}

// ---- HLC1: полный кластер (разборчик для fsck / M4+M5) ------------------------

pub const HLC_OFF_SELF: usize = 8;
pub const HLC_OFF_OID: usize = 16;
pub const HLC_OFF_GEN: usize = 24;
pub const HLC_OFF_FLAGS: usize = 28;
pub const HLC_OFF_LOGICAL: usize = 32;
pub const HLC_OFF_PAYLOAD_LEN: usize = 40;
pub const HLC_OFF_PAYLOAD_CRC: usize = 44;
pub const HLC_OFF_TYPE_ID: usize = 48;
pub const HLC_OFF_ATTR_LEN: usize = 52;
pub const HLC_OFF_PREV_LBA: usize = 56;
pub const HLC_OFF_PREV_VER: usize = 64;
pub const HLC_OFF_CTX_VER: usize = 68;
pub const HLC_OFF_CTX_OID: usize = 72;

/// Разобрать заголовок полного кластера (без TLV-разбора; атрибуты — M4).
pub fn parse_hlc1(buf: &[u8; BLK], at_lba: u64) -> HlfsResult<(u64, u64, u32, u64, u32, u32)> {
    if get_u32(buf, 0) != MAGIC_HLC1 {
        return Err(HlfsError::Corrupt(alloc::format!(
            "cluster @{at_lba}: bad magic"
        )));
    }
    if get_u16(buf, 4) != FMT {
        return Err(HlfsError::Corrupt("cluster: fmt".into()));
    }
    if !check_crc(buf) {
        return Err(HlfsError::Corrupt(alloc::format!(
            "cluster @{at_lba}: header CRC"
        )));
    }
    if get_u64(buf, HLC_OFF_SELF) != at_lba {
        return Err(HlfsError::Corrupt(alloc::format!(
            "cluster @{at_lba}: self_lba mismatch"
        )));
    }
    let attr_len = get_u32(buf, HLC_OFF_ATTR_LEN);
    if attr_len as usize > BLK - 128 - 4 {
        return Err(HlfsError::Corrupt("cluster: attr_len".into()));
    }
    Ok((
        get_u64(buf, HLC_OFF_OID),          // oid
        get_u64(buf, HLC_OFF_LOGICAL),      // logical_off
        get_u32(buf, HLC_OFF_PAYLOAD_LEN),  // payload_len
        get_u64(buf, HLC_OFF_PREV_LBA),     // prev_lba
        get_u32(buf, HLC_OFF_PREV_VER),     // prev_ver
        attr_len,                            // attr_len
    ))
}
