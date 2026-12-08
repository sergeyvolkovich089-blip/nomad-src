//! Формат транзакции журнала (§4.9, M2). Физическое журналирование:
//! транзакция = блок-дескриптор `HLJD` + образы метаданных по 4 КиБ +
//! коммит-блок `HLJC` (номер, число блоков, сквозной CRC32C по образам).
//! Образы-цели перечислены в дескрипторе; воспроизведение пишет их по
//! местам (идемпотентно).
//!
//! В журнал не пишутся данные кластеров (§4.9); порядок фиксации —
//! «данные → дескриптор и образы → FLUSH → коммит» (ordered, ЗД-1).

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use alloc::vec::Vec;

// ---- Дескриптор транзакции HLJD ---------------------------------------------

pub const JDES_OFF_TXN: usize = 8;
pub const JDES_OFF_COUNT: usize = 16;
pub const JDES_OFF_TARGETS: usize = 24;

#[derive(Debug, Clone)]
pub struct TxnDesc {
    /// Номер транзакции; монотонный, подряд при воспроизведении (§4.9).
    pub txn: u64,
    /// Цели образов: пары (LBA назначения, данные блока).
    pub targets: Vec<u64>,
}

impl TxnDesc {
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLJD);
        put_u16(buf, 4, FMT);
        put_u16(buf, 6, KIND_SUPER);
        put_u64(buf, JDES_OFF_TXN, self.txn);
        put_u32(buf, JDES_OFF_COUNT, self.targets.len() as u32);
        for (i, &t) in self.targets.iter().enumerate() {
            put_u64(buf, JDES_OFF_TARGETS + i * 8, t);
        }
        seal_crc(buf);
    }

    /// Разбор fail-closed: магия, fmt, kind, CRC, резервы, лимит целей.
    pub fn parse(buf: &[u8; BLK]) -> HlfsResult<TxnDesc> {
        if get_u32(buf, 0) != MAGIC_HLJD {
            return Err(HlfsError::Corrupt("journal desc: bad magic".into()));
        }
        if get_u16(buf, 4) != FMT {
            return Err(HlfsError::Corrupt("journal desc: fmt".into()));
        }
        if get_u16(buf, 6) != KIND_SUPER {
            return Err(HlfsError::Corrupt("journal desc: kind".into()));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt("journal desc: CRC".into()));
        }
        let count = get_u32(buf, JDES_OFF_COUNT) as usize;
        if count == 0 || count > JDESC_MAX_IMAGES {
            return Err(HlfsError::Corrupt(alloc::format!(
                "journal desc: count {count}"
            )));
        }
        // Хвост области целей обязан быть нулями (fail-closed).
        let used = JDES_OFF_TARGETS + count * 8;
        check_zero(&buf[used..BLK - 4], "journal desc tail")?;
        let mut targets = Vec::with_capacity(count);
        for i in 0..count {
            targets.push(get_u64(buf, JDES_OFF_TARGETS + i * 8));
        }
        Ok(TxnDesc {
            txn: get_u64(buf, JDES_OFF_TXN),
            targets,
        })
    }
}

// ---- Коммит-блок HLJC --------------------------------------------------------

pub const JCOM_OFF_TXN: usize = 8;
pub const JCOM_OFF_COUNT: usize = 16;
pub const JCOM_OFF_IMAGES_CRC: usize = 24;

#[derive(Debug, Clone)]
pub struct TxnCommit {
    pub txn: u64,
    pub count: u32,
    /// Сквозной CRC32C по всем образам подряд (crc32c_chain, §4.9).
    pub images_crc: u32,
}

impl TxnCommit {
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLJC);
        put_u16(buf, 4, FMT);
        put_u16(buf, 6, KIND_SUPER);
        put_u64(buf, JCOM_OFF_TXN, self.txn);
        put_u32(buf, JCOM_OFF_COUNT, self.count);
        put_u32(buf, JCOM_OFF_IMAGES_CRC, self.images_crc);
        seal_crc(buf);
    }

    /// Разбор fail-closed.
    pub fn parse(buf: &[u8; BLK]) -> HlfsResult<TxnCommit> {
        if get_u32(buf, 0) != MAGIC_HLJC {
            return Err(HlfsError::Corrupt("journal commit: bad magic".into()));
        }
        if get_u16(buf, 4) != FMT {
            return Err(HlfsError::Corrupt("journal commit: fmt".into()));
        }
        if get_u16(buf, 6) != KIND_SUPER {
            return Err(HlfsError::Corrupt("journal commit: kind".into()));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt("journal commit: CRC".into()));
        }
        check_zero(&buf[20..24], "journal commit rsv")?;
        check_zero(&buf[28..BLK - 4], "journal commit reserve")?;
        Ok(TxnCommit {
            txn: get_u64(buf, JCOM_OFF_TXN),
            count: get_u32(buf, JCOM_OFF_COUNT),
            images_crc: get_u32(buf, JCOM_OFF_IMAGES_CRC),
        })
    }
}

/// Проверка цели образа при воспроизведении: внутри тома и вне журнала
/// (образ не имеет права перезаписать сам журнал — fail-closed, §9).
pub fn validate_target(target: u64, vol_blocks: u64, j_off: u64, j_len: u64) -> HlfsResult<()> {
    if target >= vol_blocks {
        return Err(HlfsError::Corrupt(alloc::format!(
            "journal image target {target} out of volume"
        )));
    }
    if target >= j_off && target < j_off + j_len {
        return Err(HlfsError::Corrupt(alloc::format!(
            "journal image target {target} inside journal region"
        )));
    }
    Ok(())
}
