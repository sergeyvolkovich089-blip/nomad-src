//! Головы объектов (§4.3): полная `HLH1` (блок 4096) и мини `HLS1`
//! (слот 256 в блоке `HLP1`, 15 слотов). Экстенты файла — в голове, а когда
//! их слишком много — в дереве `HLX1` ([`crate::format::extent`]). Голова
//! 0.5 с экстентами в кластерах разбирается сюда же, уже в страницах
//! ([`crate::legacy`]).

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::dead::{Dead, DEAD_INLINE};
use crate::format::extent::{Extent, EXT_LEN};
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use crate::legacy::{self, OldExtent};
use alloc::vec::Vec;

// ---- Полная голова HLH1 -----------------------------------------------------

/// Список `dead` в голове.
const HEAD_DEAD: core::ops::Range<usize> = 176..176 + DEAD_INLINE * EXT_LEN;
const HEAD_VER_BLOCKS: usize = 248;

#[derive(Debug, Clone)]
pub struct Head {
    pub kind: u16,
    pub oid: u64,
    pub gen: u32,
    pub flags: u32,
    pub self_lba: u64,
    pub size: u64,
    pub cap: u32,
    /// Сколько версий у объекта было за всё время; это состояние —
    /// следующее по счёту (§4.6).
    pub ver_cur: u32,
    pub mtime: u64,
    pub ctime: u64,
    pub type_id: u32,
    pub ext_tree: u64,
    /// У корневого каталога — корень дерева истории тома (0.6, §4.6).
    pub vlog_root: u64,
    /// Линия документа — OID первого из его файлов; 0 — этот и есть первый
    /// (0.6). Её записи — прежние файлы документа.
    pub line: u64,
    /// Сколько состояний было у документа до этого файла.
    pub ver_base: u32,
    /// Новейшая из версий, которые есть; 0 — ни одной (0.6).
    pub ver_last: u32,
    /// `gen`, при котором её создали: с тех пор не менялся — новой не надо.
    pub ver_gen: u32,
    /// Прогоны, которых у этого состояния нет, а версия перед ним держит:
    /// последние — здесь, остальные — в цепочке ([`crate::format::dead`]).
    pub dead: Vec<Dead>,
    pub dead_root: u64,
    /// Блоков держат версии: их головы и всё, что в списках (0.6). Верно у
    /// нынешнего состояния, а в головах самих версий — прежнее.
    pub ver_blocks: u64,
    pub ident: [u8; 32],
    pub extents: Vec<Extent>,
    /// Экстенты кода до 14.12.2026 с коротким кластером в середине файла:
    /// страницами их не выразить. Файл читается и удаляется, правка — отказ.
    pub crooked: Vec<OldExtent>,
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
            line: 0,
            ver_base: 0,
            ver_last: 0,
            ver_gen: 0,
            dead: Vec::new(),
            dead_root: 0,
            ver_blocks: 0,
            ident: [0u8; 32],
            extents: Vec::new(),
            crooked: Vec::new(),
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

    /// У файла есть закреплённая версия.
    pub fn pinned(&self) -> bool {
        self.flags & HEAD_PINNED != 0
    }

    /// Документ хранит закреплённое: в этом файле или в одном из прежних.
    pub fn holds(&self) -> bool {
        self.flags & (HEAD_PINNED | HEAD_LINE_PINNED) != 0
    }

    pub fn is_dir(&self) -> bool {
        self.kind == KIND_DIR
    }

    /// Упаковать в блок. Resident-область уже подготовлена в `self.resident`.
    /// Экстентов — не больше [`FULL_EXTS`].
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLH1);
        put_u16(buf, 4, if self.crooked.is_empty() { FMT_PAGED } else { FMT });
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
        put_u32(buf, 68, (self.extents.len() + self.crooked.len()) as u32);
        put_u64(buf, 72, self.ext_tree);
        put_u64(buf, 80, self.vlog_root);
        put_u64(buf, 88, self.line);
        put_u32(buf, 96, self.ver_base);
        put_u32(buf, 100, self.ver_last);
        buf[104..136].copy_from_slice(&self.ident);
        put_u64(buf, 136, self.dead_root);
        put_u32(buf, 148, self.ver_gen);
        put_u16(buf, 152, self.dead.len() as u16);
        self.dead.iter().zip(buf[HEAD_DEAD].chunks_exact_mut(EXT_LEN)).for_each(|(d, rec)| d.pack(rec));
        put_u64(buf, HEAD_VER_BLOCKS, self.ver_blocks);
        buf[256..256 + RESIDENT_MAX].copy_from_slice(&self.resident);
        if self.flags & HEAD_RESIDENT == 0 {
            let area = &mut buf[HEAD_AREA..];
            self.extents.iter().zip(area.chunks_exact_mut(EXT_LEN)).for_each(|(e, rec)| e.pack(rec));
            self.crooked.iter().zip(area.chunks_exact_mut(EXT_LEN)).for_each(|(e, rec)| e.pack(rec));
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
        let paged = match get_u16(buf, 4) {
            FMT_PAGED => true,
            FMT => false,
            _ => return Err(HlfsError::Corrupt("head: fmt".into())),
        };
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
        check_zero(&buf[144..148], "head rsv")?;
        // 160..176 — автор состояния (§4.6). Здесь он ещё не пишется, но том,
        // где его запишет следующая версия, этой читать и править можно:
        // после правки он нули, то есть «неизвестен».
        check_zero(&buf[154..160], "head rsv")?;
        let (ver_cur, ver_last, dead_root) = (get_u32(buf, 44), get_u32(buf, 100), get_u64(buf, 136));
        let dead_n = usize::from(get_u16(buf, 152));
        if dead_n > DEAD_INLINE || ver_last > ver_cur || (ver_last == 0 && (dead_n > 0 || dead_root != 0)) {
            return Err(HlfsError::Corrupt(alloc::format!("head @{at_lba}: versions")));
        }
        let dead = buf[HEAD_DEAD].chunks_exact(EXT_LEN).take(dead_n).map(Dead::parse).collect::<HlfsResult<Vec<_>>>()?;
        check_zero(&buf[HEAD_DEAD.start + dead_n * EXT_LEN..HEAD_VER_BLOCKS], "head reserve")?;

        let flags = get_u32(buf, 20);
        let unknown = flags
            & !(HEAD_RESIDENT | HEAD_FRAGMENTED | HEAD_AUTOCOMMIT_CLOSE | HEAD_HOT
                | HEAD_REMOTE_CHUNKS | HEAD_IDENT_DOMAIN | HEAD_PINNED | HEAD_LINE_PINNED);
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

        // Без RESIDENT там экстенты: данными они стать не должны.
        let mut resident = [0u8; RESIDENT_MAX];
        if flags & HEAD_RESIDENT != 0 {
            resident.copy_from_slice(&buf[256..256 + RESIDENT_MAX]);
        }

        let (mut extents, mut crooked) = (Vec::new(), Vec::new());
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
                // Экстенты — либо здесь, либо в дереве HLX1 (0.6).
                let tree = paged && ext_tree != 0;
                if ext_count > FULL_EXTS || (ext_count == 0) != tree || (ext_tree != 0) != tree {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "head @{at_lba}: ext_count {ext_count}, ext_tree {ext_tree}"
                    )));
                }
                let records = buf[HEAD_AREA..].chunks_exact(EXT_LEN).take(ext_count);
                if paged {
                    extents = records.map(Extent::parse).collect::<HlfsResult<_>>()?;
                } else {
                    let old = records.map(|r| OldExtent::parse(r, cap)).collect::<HlfsResult<_>>()?;
                    (extents, crooked) = legacy::in_pages(old, cap);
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
            ver_cur,
            mtime: get_u64(buf, 48),
            ctime: get_u64(buf, 56),
            type_id: get_u32(buf, 64),
            ext_tree,
            vlog_root: get_u64(buf, 80),
            line: get_u64(buf, 88),
            ver_base: get_u32(buf, 96),
            ver_last,
            ver_gen: get_u32(buf, 148),
            dead,
            dead_root,
            ver_blocks: get_u64(buf, HEAD_VER_BLOCKS),
            ident,
            extents,
            crooked,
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
        put_u16(buf, 4, FMT_PAGED);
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
        self.extents.iter().zip(buf[80..224].chunks_exact_mut(EXT_LEN)).for_each(|(e, rec)| e.pack(rec));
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
        let paged = match get_u16(buf, 4) {
            FMT_PAGED => true,
            FMT => false,
            _ => return Err(HlfsError::Corrupt("mini: fmt".into())),
        };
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
        let records = buf[80..224].chunks_exact(EXT_LEN).take(ext_count);
        let extents = if paged {
            records.map(Extent::parse).collect::<HlfsResult<_>>()?
        } else {
            match legacy::in_pages(records.map(|r| OldExtent::parse(r, cap)).collect::<HlfsResult<_>>()?, cap) {
                (extents, crooked) if crooked.is_empty() && extents.len() <= MINI_EXTS => extents,
                _ => return Err(HlfsError::Corrupt("mini: extents".into())),
            }
        };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_later_versions_author_is_not_corruption() {
        let packed = |head: &Head| {
            let mut block = [0; BLK];
            head.pack_into(&mut block);
            block
        };
        let mut head = Head::new_dir(40, 1);
        head.self_lba = 7;
        let mut block = packed(&head);
        let with = |at: usize, block: &mut [u8; BLK]| {
            block[at] = 1;
            crate::format::seal_crc(&mut block[..]);
        };
        with(160, &mut block);
        with(175, &mut block);
        let head = Head::parse(&block, 7, 40).unwrap();
        assert!(packed(&head)[160..176].iter().all(|&b| b == 0), "unknown after a change");
        with(159, &mut block);
        assert!(Head::parse(&block, 7, 40).is_err());
    }
}
