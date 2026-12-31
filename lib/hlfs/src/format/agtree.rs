//! Деревья AG (§4.8). Свободное место — в двух: по LBA (магия `HLAL`,
//! слияние соседей) и по (размер, LBA) (магия `HLAS`, best-fit). Третье
//! (`HLAC`, 0.6) — живые страницы групп, где что-то уже умерло: (заголовок
//! группы, страниц). Узлы 4 КиБ; лист — записи (lba, len);
//! внутренний — (ключ_поддерева, LBA потомка). Ключ листовой записи:
//! по LBA → (lba, 0); по размеру → (len, lba).
//!
//! Разбор fail-closed: магия, fmt, kind, ag_index, самоссылка, уровень,
//! счётчик ≤ ёмкости, строгий порядок ключей, глубина ≤ 8 (§9), цепочка
//! листьев неубывающая. Родительских указателей нет — обход сверху вниз
//! от корня в HLA1.

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use alloc::vec::Vec;

pub const AGT_OFF_MAGIC: usize = 0;
pub const AGT_OFF_FMT: usize = 4;
pub const AGT_OFF_KIND: usize = 6;
pub const AGT_OFF_AG: usize = 8;
pub const AGT_OFF_SELF: usize = 16;
pub const AGT_OFF_COUNT: usize = 32;
pub const AGT_OFF_LEVEL: usize = 36;
pub const AGT_OFF_NEXT: usize = 40;
pub const AGT_OFF_RECS: usize = 48;

/// Сортировка дерева: по LBA или по (размер, LBA). `Live` — не отрезки, а
/// счётчики: (LBA, число).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    ByLba,
    BySize,
    Live,
}

impl SortMode {
    pub fn magic(self) -> u32 {
        match self {
            SortMode::ByLba => MAGIC_HLAL,
            SortMode::BySize => MAGIC_HLAS,
            SortMode::Live => MAGIC_HLAC,
        }
    }
}

/// Ключ записи (lba, len) в данной сортировке.
#[inline]
pub fn key_of(mode: SortMode, lba: u64, len: u64) -> (u64, u64) {
    match mode {
        SortMode::ByLba | SortMode::Live => (lba, 0),
        SortMode::BySize => (len, lba),
    }
}

/// Разобранный узел дерева.
#[derive(Debug)]
pub struct AgTreeNode {
    pub leaf: bool,
    pub level: u32,
    pub ag_index: u32,
    pub self_lba: u64,
    /// Лист: (lba, len). Внутренний: (key_a, key_b, child_lba).
    pub leaf_recs: Vec<(u64, u64)>,
    pub int_recs: Vec<((u64, u64), u64)>,
    /// Цепочка листов слева направо (0 = конец).
    pub next_lba: u64,
}

impl AgTreeNode {
    /// Упаковка узла в блок.
    pub fn pack_into(
        &self,
        mode: SortMode,
        buf: &mut [u8; BLK],
    ) {
        buf.fill(0);
        put_u32(buf, AGT_OFF_MAGIC, mode.magic());
        put_u16(buf, AGT_OFF_FMT, FMT);
        put_u16(buf, AGT_OFF_KIND, if self.leaf { KIND_NODE_LEAF } else { KIND_NODE_INTERNAL });
        put_u32(buf, AGT_OFF_AG, self.ag_index);
        put_u64(buf, AGT_OFF_SELF, self.self_lba);
        if self.leaf {
            put_u32(buf, AGT_OFF_COUNT, self.leaf_recs.len() as u32);
            put_u32(buf, AGT_OFF_LEVEL, 0);
            put_u64(buf, AGT_OFF_NEXT, self.next_lba);
            for (i, &(lba, len)) in self.leaf_recs.iter().enumerate() {
                let off = AGT_OFF_RECS + i * AGT_LEAF_REC;
                put_u64(buf, off, lba);
                put_u64(buf, off + 8, len);
            }
        } else {
            put_u32(buf, AGT_OFF_COUNT, self.int_recs.len() as u32);
            put_u32(buf, AGT_OFF_LEVEL, self.level);
            put_u64(buf, AGT_OFF_NEXT, 0);
            for (i, &((ka, kb), child)) in self.int_recs.iter().enumerate() {
                let off = AGT_OFF_RECS + i * AGT_INT_REC;
                put_u64(buf, off, ka);
                put_u64(buf, off + 8, kb);
                put_u64(buf, off + 16, child);
            }
        }
        seal_crc(buf);
    }

    /// Разбор узла fail-closed. Проверки порядка ключей делает загрузчик
    /// дерева целиком (нужен контекст соседей).
    pub fn parse(buf: &[u8; BLK], at_lba: u64, mode: SortMode) -> HlfsResult<AgTreeNode> {
        if get_u32(buf, AGT_OFF_MAGIC) != mode.magic() {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree @{at_lba}: bad magic ({:0x})", get_u32(buf, AGT_OFF_MAGIC)
            )));
        }
        if get_u16(buf, AGT_OFF_FMT) != FMT {
            return Err(HlfsError::Corrupt("AG tree: fmt".into()));
        }
        let kind = get_u16(buf, AGT_OFF_KIND);
        if kind != KIND_NODE_LEAF && kind != KIND_NODE_INTERNAL {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree @{at_lba}: kind {kind}"
            )));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree @{at_lba}: CRC"
            )));
        }
        check_zero(&buf[12..16], "AG tree rsv")?;
        check_zero(&buf[20..32], "AG tree rsv2")?;
        check_zero(&buf[44..48], "AG tree rsv3")?;
        if get_u64(buf, AGT_OFF_SELF) != at_lba {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree @{at_lba}: self_lba mismatch"
            )));
        }
        let leaf = kind == KIND_NODE_LEAF;
        let level = get_u32(buf, AGT_OFF_LEVEL);
        if leaf && level != 0 {
            return Err(HlfsError::Corrupt("AG tree leaf: level".into()));
        }
        if !leaf && (level == 0 || level > AGT_DEPTH_MAX) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree @{at_lba}: internal level {level}"
            )));
        }
        let count = get_u32(buf, AGT_OFF_COUNT) as usize;
        let cap = if leaf { AGT_LEAF_MAX } else { AGT_INT_MAX };
        if count == 0 || count > cap {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree @{at_lba}: count {count} (cap {cap})"
            )));
        }
        // Хвост области записей — нули.
        let used = AGT_OFF_RECS + count * if leaf { AGT_LEAF_REC } else { AGT_INT_REC };
        check_zero(&buf[used..BLK - 4], "AG tree tail")?;

        if leaf {
            let mut recs = Vec::with_capacity(count);
            for i in 0..count {
                let off = AGT_OFF_RECS + i * AGT_LEAF_REC;
                let lba = get_u64(buf, off);
                let len = get_u64(buf, off + 8);
                if len == 0 {
                    return Err(HlfsError::Corrupt("AG tree: zero-length extent".into()));
                }
                if lba == 0 {
                    return Err(HlfsError::Corrupt("AG tree: zero lba".into()));
                }
                recs.push((lba, len));
            }
            // Строгий порядок внутри узла (дубликат ключа — отказ).
            for w in recs.windows(2) {
                if key_of(mode, w[0].0, w[0].1) >= key_of(mode, w[1].0, w[1].1) {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "AG tree @{at_lba}: leaf order broken"
                    )));
                }
            }
            Ok(AgTreeNode {
                leaf: true,
                level: 0,
                ag_index: get_u32(buf, AGT_OFF_AG),
                self_lba: at_lba,
                leaf_recs: recs,
                int_recs: Vec::new(),
                next_lba: get_u64(buf, AGT_OFF_NEXT),
            })
        } else {
            let mut recs = Vec::with_capacity(count);
            for i in 0..count {
                let off = AGT_OFF_RECS + i * AGT_INT_REC;
                let ka = get_u64(buf, off);
                let kb = get_u64(buf, off + 8);
                let child = get_u64(buf, off + 16);
                if ka == 0 && kb == 0 {
                    return Err(HlfsError::Corrupt("AG tree: zero key".into()));
                }
                recs.push(((ka, kb), child));
            }
            for w in recs.windows(2) {
                if w[0].0 >= w[1].0 {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "AG tree @{at_lba}: internal order broken"
                    )));
                }
            }
            Ok(AgTreeNode {
                leaf: false,
                level,
                ag_index: get_u32(buf, AGT_OFF_AG),
                self_lba: at_lba,
                leaf_recs: Vec::new(),
                int_recs: recs,
                next_lba: 0,
            })
        }
    }
}
