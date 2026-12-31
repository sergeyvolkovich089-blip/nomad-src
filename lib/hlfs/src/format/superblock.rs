//! Суперблок тома (§4.2). Три копии: A (LBA 0), C (vol/2), B (vol−1);
//! монтируется валидная с наибольшим `generation`.

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::ledger::Ledger;
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};

pub const SB_OFF_INCOMPAT: usize = 8;
pub const SB_OFF_RO_COMPAT: usize = 12;
pub const SB_OFF_COMPAT: usize = 16;
pub const SB_OFF_UUID: usize = 20;
pub const SB_OFF_VOL_BLOCKS: usize = 36;
pub const SB_OFF_AG_SIZE: usize = 44;
pub const SB_OFF_JOURNAL_OFF: usize = 52;
pub const SB_OFF_JOURNAL_LEN: usize = 60;
pub const SB_OFF_OBJ_ROOT: usize = 68;
pub const SB_OFF_ROOT_OID: usize = 76;
pub const SB_OFF_GENERATION: usize = 84;
pub const SB_OFF_MOUNT_COUNT: usize = 88;
pub const SB_OFF_STATE: usize = 92;
pub const SB_OFF_OID_NEXT: usize = 96;
pub const SB_OFF_CLUSTER_CAP: usize = 104;
pub const SB_OFF_AG_COUNT: usize = 108;
pub const SB_OFF_SB_C_LBA: usize = 112;
/// Хвост журнала-лога: блок, номер и CRC предыдущего заголовка (0.5; у
/// тома без [`INCOMPAT_LOG`] — нули).
pub const SB_OFF_LOG_TAIL: usize = 120;
pub const SB_OFF_LOG_TXN: usize = 128;
pub const SB_OFF_LOG_PREV: usize = 136;
/// Книга истории (0.6; у тома без [`INCOMPAT_HISTORY`] — нули).
pub const SB_OFF_LEDGER: usize = 140;
pub const SB_RSV_BEGIN: usize = SB_OFF_LEDGER + Ledger::LEN;

#[derive(Debug, Clone)]
pub struct Superblock {
    pub incompat: u32,
    pub ro_compat: u32,
    pub compat: u32,
    pub uuid: [u8; 16],
    pub vol_blocks: u64,
    pub ag_size: u64,
    pub journal_off: u64,
    pub journal_len: u64,
    pub obj_root: u64,
    pub root_oid: u64,
    pub generation: u32,
    pub mount_count: u32,
    pub state: u32,
    pub oid_next: u64,
    pub cluster_cap: u32,
    pub ag_count: u32,
    pub sb_c_lba: u64,
    /// Первая транзакция журнала, что ещё не вся на своих местах.
    pub log_tail: u64,
    pub log_txn: u64,
    pub log_prev: u32,
    /// Какой она была на последнем checkpoint.
    pub ledger: Ledger,
}

impl Default for Superblock {
    fn default() -> Self {
        Superblock {
            incompat: 0,
            ro_compat: 0,
            compat: 0,
            uuid: [0u8; 16],
            vol_blocks: 0,
            ag_size: ag_default_blocks(),
            journal_off: JOURNAL_OFF,
            journal_len: JOURNAL_DEFAULT_BLOCKS,
            obj_root: 0,
            root_oid: OID_ROOT,
            generation: 1,
            mount_count: 0,
            state: SB_CLEAN,
            oid_next: OID_FIRST_FREE,
            cluster_cap: CLUSTER_CAP_DEFAULT,
            ag_count: 1,
            sb_c_lba: 0,
            log_tail: 0,
            log_txn: 0,
            log_prev: 0,
            ledger: Ledger::default(),
        }
    }
}

impl Superblock {
    /// Упаковать в блок 4096 (с CRC).
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLFS);
        put_u16(buf, 4, FMT);
        put_u16(buf, 6, KIND_SUPER);
        put_u32(buf, SB_OFF_INCOMPAT, self.incompat);
        put_u32(buf, SB_OFF_RO_COMPAT, self.ro_compat);
        put_u32(buf, SB_OFF_COMPAT, self.compat);
        buf[SB_OFF_UUID..SB_OFF_UUID + 16].copy_from_slice(&self.uuid);
        put_u64(buf, SB_OFF_VOL_BLOCKS, self.vol_blocks);
        put_u64(buf, SB_OFF_AG_SIZE, self.ag_size);
        put_u64(buf, SB_OFF_JOURNAL_OFF, self.journal_off);
        put_u64(buf, SB_OFF_JOURNAL_LEN, self.journal_len);
        put_u64(buf, SB_OFF_OBJ_ROOT, self.obj_root);
        put_u64(buf, SB_OFF_ROOT_OID, self.root_oid);
        put_u32(buf, SB_OFF_GENERATION, self.generation);
        put_u32(buf, SB_OFF_MOUNT_COUNT, self.mount_count);
        put_u32(buf, SB_OFF_STATE, self.state);
        put_u64(buf, SB_OFF_OID_NEXT, self.oid_next);
        put_u32(buf, SB_OFF_CLUSTER_CAP, self.cluster_cap);
        put_u32(buf, SB_OFF_AG_COUNT, self.ag_count);
        put_u64(buf, SB_OFF_SB_C_LBA, self.sb_c_lba);
        put_u64(buf, SB_OFF_LOG_TAIL, self.log_tail);
        put_u64(buf, SB_OFF_LOG_TXN, self.log_txn);
        put_u32(buf, SB_OFF_LOG_PREV, self.log_prev);
        buf[SB_OFF_LEDGER..SB_RSV_BEGIN].copy_from_slice(&self.ledger.pack());
        seal_crc(buf);
    }

    /// Разобрать блок 4096. Fail-closed: магия, fmt, kind, CRC, резервы,
    /// границы геометрии.
    pub fn parse(buf: &[u8; BLK]) -> HlfsResult<Superblock> {
        if get_u32(buf, 0) != MAGIC_HLFS {
            return Err(HlfsError::Corrupt("superblock: bad magic".into()));
        }
        if get_u16(buf, 4) != FMT {
            return Err(HlfsError::Corrupt(alloc::format!(
                "superblock: fmt {:#x} != {FMT:#x}",
                get_u16(buf, 4)
            )));
        }
        if get_u16(buf, 6) != KIND_SUPER {
            return Err(HlfsError::Corrupt("superblock: bad kind".into()));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt("superblock: CRC mismatch".into()));
        }
        check_zero(&buf[SB_RSV_BEGIN..BLK - 4], "superblock reserve")?;
        let sb = Superblock {
            incompat: get_u32(buf, SB_OFF_INCOMPAT),
            ro_compat: get_u32(buf, SB_OFF_RO_COMPAT),
            compat: get_u32(buf, SB_OFF_COMPAT),
            uuid: {
                let mut u = [0u8; 16];
                u.copy_from_slice(&buf[SB_OFF_UUID..SB_OFF_UUID + 16]);
                u
            },
            vol_blocks: get_u64(buf, SB_OFF_VOL_BLOCKS),
            ag_size: get_u64(buf, SB_OFF_AG_SIZE),
            journal_off: get_u64(buf, SB_OFF_JOURNAL_OFF),
            journal_len: get_u64(buf, SB_OFF_JOURNAL_LEN),
            obj_root: get_u64(buf, SB_OFF_OBJ_ROOT),
            root_oid: get_u64(buf, SB_OFF_ROOT_OID),
            generation: get_u32(buf, SB_OFF_GENERATION),
            mount_count: get_u32(buf, SB_OFF_MOUNT_COUNT),
            state: get_u32(buf, SB_OFF_STATE),
            oid_next: get_u64(buf, SB_OFF_OID_NEXT),
            cluster_cap: get_u32(buf, SB_OFF_CLUSTER_CAP),
            ag_count: get_u32(buf, SB_OFF_AG_COUNT),
            sb_c_lba: get_u64(buf, SB_OFF_SB_C_LBA),
            log_tail: get_u64(buf, SB_OFF_LOG_TAIL),
            log_txn: get_u64(buf, SB_OFF_LOG_TXN),
            log_prev: get_u32(buf, SB_OFF_LOG_PREV),
            ledger: Ledger::parse(&buf[SB_OFF_LEDGER..SB_RSV_BEGIN]),
        };
        sb.validate()?;
        Ok(sb)
    }

    /// Геометрия и лимиты (приложение A).
    fn validate(&self) -> HlfsResult<()> {
        if self.vol_blocks == 0 || self.vol_blocks > MAX_VOLUME_BYTES / BLK as u64 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "superblock: vol_blocks {}",
                self.vol_blocks
            )));
        }
        if self.journal_off != JOURNAL_OFF {
            return Err(HlfsError::Corrupt("superblock: journal_off".into()));
        }
        if self.journal_len < 8 || self.journal_off + self.journal_len >= self.vol_blocks {
            return Err(HlfsError::Corrupt("superblock: journal region".into()));
        }
        if self.ag_size < 1024 {
            return Err(HlfsError::Corrupt("superblock: ag_size".into()));
        }
        if self.ag_count == 0
            || ((self.ag_count as u64)
                .checked_mul(self.ag_size as u64)
                .is_none_or(|total| total > self.vol_blocks.saturating_mul(2)))
        {
            return Err(HlfsError::Corrupt("superblock: ag_count".into()));
        }
        if self.obj_root == 0 || self.obj_root >= self.vol_blocks {
            return Err(HlfsError::Corrupt("superblock: obj_root".into()));
        }
        if self.root_oid != OID_ROOT {
            return Err(HlfsError::Corrupt("superblock: root_oid".into()));
        }
        if self.oid_next < OID_FIRST_FREE || self.oid_next > MAX_OBJECTS * 4 {
            return Err(HlfsError::Corrupt("superblock: oid_next".into()));
        }
        if !cluster_cap_valid(self.cluster_cap) {
            return Err(HlfsError::Corrupt("superblock: cluster_cap".into()));
        }
        if self.state > SB_DIRTY {
            return Err(HlfsError::Corrupt("superblock: state".into()));
        }
        if self.sb_c_lba != self.vol_blocks / 2 {
            return Err(HlfsError::Corrupt("superblock: sb_c_lba".into()));
        }
        let log_ok = self.log_txn != 0
            && self.log_tail > self.journal_off
            && self.log_tail < self.journal_off + self.journal_len;
        if self.incompat & INCOMPAT_HISTORY == 0 && self.ledger != Ledger::default() {
            return Err(HlfsError::Corrupt("superblock: history".into()));
        }
        if self.incompat & INCOMPAT_LOG != 0 && !log_ok {
            return Err(HlfsError::Corrupt("superblock: log tail".into()));
        }
        Ok(())
    }

    /// Позиции трёх копий: (A, C, B).
    pub fn copies(vol_blocks: u64) -> (u64, u64, u64) {
        (0, vol_blocks / 2, vol_blocks - 1)
    }
}

/// Суперблок журнала 0.4 `HLJ1`: только чтение ([`crate::legacy`]).
/// `head == tail == 0` — журнал с начала кольца.
pub mod journal_sb {
    use super::*;

    pub struct JournalSb {
        pub tail: u64,
        /// Номер следующей транзакции (монотонный, §4.9).
        pub txn_next: u64,
    }

    impl JournalSb {
        pub fn parse(buf: &[u8; BLK]) -> HlfsResult<JournalSb> {
            if get_u32(buf, 0) != MAGIC_HLJ1 {
                return Err(HlfsError::Corrupt("journal sb: bad magic".into()));
            }
            if get_u16(buf, 4) != FMT {
                return Err(HlfsError::Corrupt("journal sb: fmt".into()));
            }
            if !check_crc(buf) {
                return Err(HlfsError::Corrupt("journal sb: CRC".into()));
            }
            check_zero(&buf[40..BLK - 4], "journal sb reserve")?;
            let state = get_u32(buf, 12);
            if state > JOURNAL_ACTIVE {
                return Err(HlfsError::Corrupt("journal sb: state".into()));
            }
            Ok(JournalSb {
                tail: get_u64(buf, 24),
                txn_next: get_u64(buf, 32),
            })
        }
    }
}

/// Заголовок группы выделения `HLA1` (§4.8). Корни деревьев свободного
/// места: `free_root` — B+tree по LBA (HLAL), `free_size_root` — B+tree по
/// (размер, LBA) (HLAS); `live_root` — дерево живых страниц групп
/// (HLAC, 0 = пусто). M0-образы: все корни 0 — образ без аллокатора.
pub mod ag_header {
    use super::*;

    pub struct AgHeader {
        pub ag_index: u32,
        pub ag_base: u64,
        /// Корень B+tree свободного места по LBA (HLAL).
        pub free_root: u64,
        /// Корень B+tree по (размер, LBA) (HLAS).
        pub free_size_root: u64,
        /// Корень дерева живых страниц групп (HLAC, 0.6); 0 — все целы.
        pub live_root: u64,
    }

    impl AgHeader {
        pub fn pack_into(&self, buf: &mut [u8; BLK]) {
            buf.fill(0);
            put_u32(buf, 0, MAGIC_HLA1);
            put_u16(buf, 4, FMT);
            put_u16(buf, 6, KIND_SUPER);
            put_u32(buf, 8, self.ag_index);
            put_u64(buf, 16, self.ag_base);
            put_u64(buf, 24, self.free_root);
            put_u64(buf, 32, self.free_size_root);
            put_u64(buf, 40, self.live_root);
            seal_crc(buf);
        }

        pub fn parse(buf: &[u8; BLK], at_lba: u64) -> HlfsResult<AgHeader> {
            if get_u32(buf, 0) != MAGIC_HLA1 {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "AG header @{at_lba}: bad magic"
                )));
            }
            if get_u16(buf, 4) != FMT {
                return Err(HlfsError::Corrupt("AG header: fmt".into()));
            }
            if !check_crc(buf) {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "AG header @{at_lba}: CRC"
                )));
            }
            check_zero(&buf[12..16], "AG header rsv")?;
            check_zero(&buf[48..BLK - 4], "AG header reserve")?;
            let h = AgHeader {
                ag_index: get_u32(buf, 8),
                ag_base: get_u64(buf, 16),
                free_root: get_u64(buf, 24),
                free_size_root: get_u64(buf, 32),
                live_root: get_u64(buf, 40),
            };
            if h.ag_base != at_lba {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "AG header @{at_lba}: self_lba mismatch ({})",
                    h.ag_base
                )));
            }
            Ok(h)
        }
    }
}
