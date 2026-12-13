//! Головы объектов (§4.3): полная `HLH1` (блок 4096) и мини `HLS1`
//! (слот 256 в блоке `HLP1`, 15 слотов). Экстент — 24 байта, `logical_off`
//! выводится накоплением (§4.3): прогон однороден по ёмкости, все кластеры
//! полные, кроме последнего; внутренний частичный кластер разрывает прогон.

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use alloc::vec::Vec;

// ---- Экстент (24 Б) ---------------------------------------------------------

pub const EXT_OFF_LBA: usize = 0;
pub const EXT_OFF_COUNT: usize = 8;
pub const EXT_OFF_LAST_LEN: usize = 12;
pub const EXT_OFF_FLAGS: usize = 16;
pub const EXT_OFF_RSV: usize = 20;
pub const EXT_LEN: usize = 24;

#[derive(Debug, Clone, PartialEq)]
pub struct Extent {
    pub lba: u64,
    /// Число кластеров прогона (все полные, кроме последнего).
    pub count: u32,
    /// Payload последнего кластера (байт); 0 = полный.
    pub last_len: u32,
    pub flags: u32,
}

/// Раскладка экстентов файла (§4.3): неполным бывает только последний,
/// сумма длин — размер файла. Пустой список — resident, проверять нечего.
pub fn check_extent_layout(extents: &[Extent], size: u64, cap: u64) -> Result<(), alloc::string::String> {
    let Some((_, body)) = extents.split_last() else { return Ok(()) };
    if let Some(i) = body.iter().position(|e| e.last_len != 0) {
        return Err(alloc::format!("экстент {i} из {}: неполный кластер в середине файла", extents.len()));
    }
    let sum: u64 = extents.iter().map(|e| e.byte_len(cap)).sum();
    if sum != size {
        return Err(alloc::format!("экстенты покрывают {sum} байт, размер файла {size}"));
    }
    Ok(())
}

impl Extent {
    pub fn pack(&self, buf: &mut [u8]) {
        put_u64(buf, EXT_OFF_LBA, self.lba);
        put_u32(buf, EXT_OFF_COUNT, self.count);
        put_u32(buf, EXT_OFF_LAST_LEN, self.last_len);
        put_u32(buf, EXT_OFF_FLAGS, self.flags);
        put_u32(buf, EXT_OFF_RSV, 0);
    }

    pub fn parse(buf: &[u8]) -> HlfsResult<Extent> {
        if get_u32(buf, EXT_OFF_RSV) != 0 {
            return Err(HlfsError::Corrupt("extent: reserved bytes".into()));
        }
        Ok(Extent {
            lba: get_u64(buf, EXT_OFF_LBA),
            count: get_u32(buf, EXT_OFF_COUNT),
            last_len: get_u32(buf, EXT_OFF_LAST_LEN),
            flags: get_u32(buf, EXT_OFF_FLAGS),
        })
    }

    /// Длина прогона в байтах при ёмкости кластера `cap`.
    pub fn byte_len(&self, cap: u64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        if self.last_len == 0 {
            self.count as u64 * cap
        } else {
            (self.count as u64 - 1) * cap + self.last_len as u64
        }
    }

    /// Длина кластера `i` прогона (байт).
    pub fn cluster_len(&self, i: u64, cap: u64) -> u64 {
        if self.last_len != 0 && i + 1 == self.count as u64 {
            self.last_len as u64
        } else {
            cap
        }
    }

    /// fail-closed проверка экстента (границы, флаги, last_len).
    pub fn validate(&self, cap: u64, vol_blocks: u64) -> HlfsResult<()> {
        if self.count == 0 {
            return Err(HlfsError::Corrupt("extent: count=0".into()));
        }
        if self.count > u32::MAX - 1 && self.last_len == 0 {
            return Err(HlfsError::Corrupt("extent: count overflows".into()));
        }
        let cap_max = (u32::MAX as u64) * cap; // защита от переполнения u32*cap
        if self.byte_len(cap) > cap_max || self.byte_len(cap) > MAX_FILE_BYTES {
            return Err(HlfsError::Corrupt("extent: length overflow".into()));
        }
        if self.last_len != 0 && (self.last_len as u64) > cap {
            return Err(HlfsError::Corrupt("extent: last_len > cap".into()));
        }
        if self.lba == 0 && self.flags & EXT_HOLE == 0 {
            return Err(HlfsError::Corrupt("extent: lba=0".into()));
        }
        if self.lba >= vol_blocks {
            return Err(HlfsError::Corrupt(alloc::format!(
                "extent: lba {} >= vol",
                self.lba
            )));
        }
        // Прогон целиком внутри тома: пре-фикс проверял только первый
        // блок — прогон, свисающий за vol_blocks, уводил блочный слой
        // за диск (аудит 2026-11-14, LOW). Дыры (lba=0) не обязаны
        // именовать физический прогон.
        if self.lba != 0
            && self
                .lba
                .checked_add(self.count as u64)
                .is_none_or(|end| end > vol_blocks)
        {
            return Err(HlfsError::Corrupt(alloc::format!(
                "extent: run {} + {} past vol",
                self.lba, self.count
            )));
        }
        let unknown = self.flags & !(EXT_UNWRITTEN | EXT_SHARED | EXT_REMOTE | EXT_CACHED | EXT_HOLE | EXT_GROUPED);
        if unknown != 0 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "extent: unknown flags {unknown:#x}"
            )));
        }
        Ok(())
    }
}

// ---- Полная голова HLH1 -----------------------------------------------------

#[derive(Debug, Clone)]
pub struct Head {
    pub kind: u16,
    pub oid: u64,
    pub gen: u32,
    pub flags: u32,
    pub self_lba: u64,
    pub size: u64,
    pub cap: u32,
    pub ver_cur: u32,
    pub mtime: u64,
    pub ctime: u64,
    pub type_id: u32,
    pub ext_tree: u64,
    pub vlog_root: u64,
    pub ident: [u8; 32],
    pub extents: Vec<Extent>,
    /// Resident-область 256..4092: данные (FILE+RESIDENT) или записи каталога.
    pub resident: [u8; RESIDENT_MAX],
}

impl Head {
    pub fn new_file(oid: u64, gen: u32) -> Self {
        Head {
            kind: KIND_FILE,
            oid,
            gen,
            flags: 0,
            self_lba: 0,
            size: 0,
            cap: CLUSTER_CAP_DEFAULT,
            ver_cur: 0,
            mtime: 0,
            ctime: 0,
            type_id: 0,
            ext_tree: 0,
            vlog_root: 0,
            ident: [0u8; 32],
            extents: Vec::new(),
            resident: [0u8; RESIDENT_MAX],
        }
    }

    /// Новая голова каталога: RESIDENT с пустым resident-каталогом (§4.3,
    /// та же форма, что у корня mkfs); записи добавляет pack_dir (ops).
    /// Каталоги рождаются только полными головами: resident/цепочка HLD1
    /// требуют её (§4.3), мини-слот — удел пустых системных объектов.
    pub fn new_dir(oid: u64, gen: u32) -> Self {
        let mut h = Self::new_file(oid, gen);
        h.kind = KIND_DIR;
        h.flags = HEAD_RESIDENT;
        // Пустой resident-каталог: count = 0 (resident уже нулевой;
        // запись явная — формат [count:u16][entries...], §4.7).
        h.resident[0] = 0;
        h.resident[1] = 0;
        h
    }

    pub fn is_dir(&self) -> bool {
        self.kind == KIND_DIR
    }

    /// Упаковать в блок. Resident-область уже подготовлена в `self.resident`.
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLH1);
        put_u16(buf, 4, FMT);
        put_u16(buf, 6, self.kind);
        put_u64(buf, 8, self.oid);
        put_u32(buf, 16, self.gen);
        put_u32(buf, 20, self.flags);
        put_u64(buf, 24, self.self_lba);
        put_u64(buf, 32, self.size);
        put_u32(buf, 40, self.cap);
        put_u32(buf, 44, self.ver_cur);
        put_u64(buf, 48, self.mtime);
        put_u64(buf, 56, self.ctime);
        put_u32(buf, 64, self.type_id);
        put_u32(buf, 68, self.extents.len() as u32);
        put_u64(buf, 72, self.ext_tree);
        put_u64(buf, 80, self.vlog_root);
        buf[104..136].copy_from_slice(&self.ident);
        buf[256..256 + RESIDENT_MAX].copy_from_slice(&self.resident);
        if self.flags & HEAD_RESIDENT == 0 {
            for (i, e) in self.extents.iter().enumerate() {
                let off = 256 + i * EXT_LEN;
                let mut ebuf = [0u8; EXT_LEN];
                e.pack(&mut ebuf);
                buf[off..off + EXT_LEN].copy_from_slice(&ebuf);
            }
        }
        seal_crc(buf);
    }

    /// Разобрать блок полной головы. `at_lba` — фактическая позиция для
    /// самоссылки. Fail-closed: магия, fmt, kind, CRC, самоссылка, OID,
    /// резервы, лимиты экстентов.
    pub fn parse(buf: &[u8; BLK], at_lba: u64, expect_oid: u64) -> HlfsResult<Head> {
        if get_u32(buf, 0) != MAGIC_HLH1 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "head @{at_lba}: bad magic"
            )));
        }
        if get_u16(buf, 4) != FMT {
            return Err(HlfsError::Corrupt("head: fmt".into()));
        }
        let kind = get_u16(buf, 6);
        if kind != KIND_FILE && kind != KIND_DIR {
            return Err(HlfsError::Corrupt("head: kind".into()));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "head @{at_lba}: CRC mismatch"
            )));
        }
        let self_lba = get_u64(buf, 24);
        if self_lba != at_lba {
            return Err(HlfsError::Corrupt(alloc::format!(
                "head @{at_lba}: self_lba mismatch ({self_lba})"
            )));
        }
        let oid = get_u64(buf, 8);
        if expect_oid != 0 && oid != expect_oid {
            return Err(HlfsError::Corrupt(alloc::format!(
                "head @{at_lba}: oid {oid} != expected {expect_oid}"
            )));
        }
        check_zero(&buf[88..104], "head rsv (ex key_ref)")?;
        check_zero(&buf[136..256], "head reserve")?;

        let flags = get_u32(buf, 20);
        let unknown = flags
            & !(HEAD_RESIDENT | HEAD_FRAGMENTED | HEAD_VERSIONED | HEAD_AUTOCOMMIT_CLOSE
                | HEAD_HOT | HEAD_REMOTE_CHUNKS | HEAD_IDENT_DOMAIN);
        if unknown != 0 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "head: unknown flags {unknown:#x}"
            )));
        }

        let cap = get_u32(buf, 40);
        if !cluster_cap_valid(cap) {
            return Err(HlfsError::Corrupt("head: cluster_cap".into()));
        }
        let size = get_u64(buf, 32);
        if size > MAX_FILE_BYTES {
            return Err(HlfsError::Corrupt("head: size over limit".into()));
        }

        let mut resident = [0u8; RESIDENT_MAX];
        resident.copy_from_slice(&buf[256..256 + RESIDENT_MAX]);

        let mut extents = Vec::new();
        let ext_count = get_u32(buf, 68) as usize;
        let ext_tree = get_u64(buf, 72);
        if flags & HEAD_RESIDENT == 0 {
            if kind == KIND_DIR {
                // Каталог: ext_tree — корень цепочки HLD1 (§4.7); экстентов нет.
                if ext_count != 0 {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "head @{at_lba}: каталог с экстентами данных"
                    )));
                }
                if ext_tree == 0 {
                    // Пустой не-resident каталог недопустим: пустые — resident.
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "head @{at_lba}: каталог без ext_tree"
                    )));
                }
            } else {
                if ext_count == 0 || ext_count > FULL_EXTS {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "head @{at_lba}: ext_count {ext_count}"
                    )));
                }
                if ext_tree != 0 {
                    // ext_tree (HLX1) — M3; читатель обязан отказаться.
                    return Err(HlfsError::Unsupported("HLX1 extent tree (M3)"));
                }
                for i in 0..ext_count {
                    let off = 256 + i * EXT_LEN;
                    let e = Extent::parse(&buf[off..off + EXT_LEN])?;
                    extents.push(e);
                }
            }
        } else {
            if ext_count != 0 {
                return Err(HlfsError::Corrupt("head: RESIDENT with extents".into()));
            }
            if size > RESIDENT_MAX as u64 {
                return Err(HlfsError::Corrupt("head: RESIDENT size".into()));
            }
        }

        let mut ident = [0u8; 32];
        ident.copy_from_slice(&buf[104..136]);

        Ok(Head {
            kind,
            oid,
            gen: get_u32(buf, 16),
            flags,
            self_lba,
            size,
            cap,
            ver_cur: get_u32(buf, 44),
            mtime: get_u64(buf, 48),
            ctime: get_u64(buf, 56),
            type_id: get_u32(buf, 64),
            ext_tree,
            vlog_root: get_u64(buf, 80),
            ident,
            extents,
            resident,
        })
    }
}

// ---- Мини-голова HLS1 в блоке HLP1 --------------------------------------------

/// Слот мини-головы: 256 байт, собственный CRC в конце (§4.3).
pub const MINI_SLOT: usize = 256;
/// Заголовок блока HLP1: 64 байта, слоты с 64 по 3904.
pub const HLP1_HDR: usize = 64;

#[derive(Debug, Clone)]
pub struct MiniHead {
    pub kind: u16,
    pub oid: u64,
    pub gen: u32,
    pub flags: u32,
    pub self_block_lba: u64,
    pub slot: u8,
    pub size: u64,
    pub cap: u32,
    pub ver_cur: u32,
    pub mtime: u64,
    pub ctime: u64,
    pub type_id: u32,
    pub vlog_root: u64,
    pub extents: Vec<Extent>,
}

impl MiniHead {
    pub fn from_head(h: &Head, slot: u8) -> HlfsResult<MiniHead> {
        if h.extents.len() > MINI_EXTS {
            return Err(HlfsError::Inval("too many extents for mini".into()));
        }
        if h.flags & HEAD_RESIDENT != 0 {
            return Err(HlfsError::Inval("RESIDENT needs full head".into()));
        }
        Ok(MiniHead {
            kind: h.kind,
            oid: h.oid,
            gen: h.gen,
            flags: h.flags & !HEAD_RESIDENT,
            self_block_lba: 0,
            slot,
            size: h.size,
            cap: h.cap,
            ver_cur: h.ver_cur,
            mtime: h.mtime,
            ctime: h.ctime,
            type_id: h.type_id,
            vlog_root: h.vlog_root,
            extents: h.extents.clone(),
        })
    }

    /// Упаковать слот в 256 байт (без записи в блок — это делает Hlp1Block).
    pub fn pack_slot(&self, buf: &mut [u8; MINI_SLOT]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLS1);
        put_u16(buf, 4, FMT);
        put_u16(buf, 6, self.kind);
        put_u64(buf, 8, self.oid);
        put_u32(buf, 16, self.gen);
        put_u32(buf, 20, self.flags);
        put_u64(buf, 24, self.size);
        put_u32(buf, 32, self.cap);
        put_u32(buf, 36, self.ver_cur);
        put_u64(buf, 40, self.mtime);
        put_u64(buf, 48, self.ctime);
        put_u32(buf, 56, self.type_id);
        put_u32(buf, 60, self.extents.len() as u32);
        put_u64(buf, 64, self.vlog_root);
        put_u64(buf, 72, self.self_block_lba);
        for (i, e) in self.extents.iter().enumerate() {
            let off = 80 + i * EXT_LEN;
            let mut ebuf = [0u8; EXT_LEN];
            e.pack(&mut ebuf);
            buf[off..off + EXT_LEN].copy_from_slice(&ebuf);
        }
        seal_crc(buf);
    }

    /// Разобрать слот: fail-closed, включая самоссылку на блок HLP1.
    pub fn parse_slot(
        buf: &[u8; MINI_SLOT],
        block_lba: u64,
        slot: u8,
        expect_oid: u64,
    ) -> HlfsResult<MiniHead> {
        if get_u32(buf, 0) != MAGIC_HLS1 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "mini slot {slot} @block {block_lba}: bad magic"
            )));
        }
        if get_u16(buf, 4) != FMT {
            return Err(HlfsError::Corrupt("mini: fmt".into()));
        }
        let kind = get_u16(buf, 6);
        if kind != KIND_FILE && kind != KIND_DIR {
            return Err(HlfsError::Corrupt("mini: kind".into()));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "mini slot {slot} @block {block_lba}: CRC"
            )));
        }
        let self_block = get_u64(buf, 72);
        if self_block != block_lba {
            return Err(HlfsError::Corrupt(alloc::format!(
                "mini slot {slot}: self_block_lba {self_block} != {block_lba}"
            )));
        }
        let oid = get_u64(buf, 8);
        if expect_oid != 0 && oid != expect_oid {
            return Err(HlfsError::Corrupt(alloc::format!(
                "mini: oid {oid} != expected {expect_oid}"
            )));
        }
        check_zero(&buf[224..248], "mini reserve")?;
        check_zero(&buf[248..252], "mini rsv2")?;

        let flags = get_u32(buf, 20);
        if flags & HEAD_RESIDENT != 0 {
            return Err(HlfsError::Corrupt("mini: RESIDENT not allowed".into()));
        }
        let cap = get_u32(buf, 32);
        if !cluster_cap_valid(cap) {
            return Err(HlfsError::Corrupt("mini: cluster_cap".into()));
        }
        let size = get_u64(buf, 24);
        if size > MAX_FILE_BYTES {
            return Err(HlfsError::Corrupt("mini: size".into()));
        }
        let ext_count = get_u32(buf, 60) as usize;
        if ext_count > MINI_EXTS {
            return Err(HlfsError::Corrupt("mini: ext_count".into()));
        }
        if size > 0 && ext_count == 0 && kind == KIND_FILE {
            return Err(HlfsError::Corrupt("mini: size without extents".into()));
        }
        let mut extents = Vec::new();
        for i in 0..ext_count {
            let off = 80 + i * EXT_LEN;
            extents.push(Extent::parse(&buf[off..off + EXT_LEN])?);
        }
        Ok(MiniHead {
            kind,
            oid,
            gen: get_u32(buf, 16),
            flags,
            self_block_lba: block_lba,
            slot,
            size,
            cap,
            ver_cur: get_u32(buf, 36),
            mtime: get_u64(buf, 40),
            ctime: get_u64(buf, 48),
            type_id: get_u32(buf, 56),
            vlog_root: get_u64(buf, 64),
            extents,
        })
    }
}

/// Блок мини-голов `HLP1`: 15 слотов + заголовок с битмапой занятости.
#[derive(Debug)]
pub struct Hlp1Block {
    pub self_lba: u64,
    pub bitmap: u32,
    pub slots: Vec<MiniHead>,
}

impl Hlp1Block {
    pub fn empty(self_lba: u64) -> Self {
        Hlp1Block {
            self_lba,
            bitmap: 0,
            slots: Vec::new(),
        }
    }

    /// Собрать блок из слотов (slot = индекс 0..15); незанятые слоты нули.
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLP1);
        put_u16(buf, 4, FMT);
        put_u16(buf, 6, KIND_SUPER);
        put_u64(buf, 8, self.self_lba);
        put_u32(buf, 16, self.bitmap);
        for m in &self.slots {
            let base = HLP1_HDR + m.slot as usize * MINI_SLOT;
            let mut sbuf = [0u8; MINI_SLOT];
            m.pack_slot(&mut sbuf);
            buf[base..base + MINI_SLOT].copy_from_slice(&sbuf);
        }
        seal_crc(buf);
    }

    pub fn parse(buf: &[u8; BLK], at_lba: u64) -> HlfsResult<Hlp1Block> {
        if get_u32(buf, 0) != MAGIC_HLP1 {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLP1 @{at_lba}: bad magic"
            )));
        }
        if get_u16(buf, 4) != FMT {
            return Err(HlfsError::Corrupt("HLP1: fmt".into()));
        }
        if get_u16(buf, 6) != KIND_SUPER {
            return Err(HlfsError::Corrupt("HLP1: kind".into()));
        }
        if !check_crc(buf) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLP1 @{at_lba}: CRC"
            )));
        }
        if get_u64(buf, 8) != at_lba {
            return Err(HlfsError::Corrupt(alloc::format!(
                "HLP1 @{at_lba}: self_lba mismatch"
            )));
        }
        check_zero(&buf[20..HLP1_HDR], "HLP1 header reserve")?;
        let bitmap = get_u32(buf, 16);
        if bitmap >> HLP1_SLOTS != 0 {
            // Биты ≥ HLP1_SLOTS зарезервированы: разбор игнорировал их —
            // крафтовый блок возил мусор, который слотовая математика
            // никогда не увидела бы (аудит 2026-11-14, LOW). Отказ, как
            // и для резерва заголовка.
            return Err(HlfsError::Corrupt("HLP1: reserved bitmap bits".into()));
        }
        // Хвост области слотов до CRC — тоже резерв: нули или отказ.
        check_zero(
            &buf[HLP1_HDR + HLP1_SLOTS * MINI_SLOT..BLK - 4],
            "HLP1 slot-area tail",
        )?;
        let mut slots = Vec::new();
        for slot in 0..HLP1_SLOTS {
            if bitmap & (1 << slot) == 0 {
                continue;
            }
            let base = HLP1_HDR + slot * MINI_SLOT;
            let mut sbuf = [0u8; MINI_SLOT];
            sbuf.copy_from_slice(&buf[base..base + MINI_SLOT]);
            slots.push(MiniHead::parse_slot(&sbuf, at_lba, slot as u8, 0)?);
        }
        Ok(Hlp1Block {
            self_lba: at_lba,
            bitmap,
            slots,
        })
    }
}
