//! fsck (§8.5). Уровень 0: суперблоки, журнал, AG-заголовки, таблица
//! объектов, головы, каталоги (+deep: per-page CRC). Уровень 1 —
//! воспроизведение журнала при монтировании (§4.9). Уровень 2 (M2):
//! обход таблицы → головы → экстенты → кластеры, сверка аллокатора
//! (I4), учёт блоков, инвариант I7. Уровень 3 — M7.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::format::head::check_extent_layout;
use crate::format::superblock::Superblock;
use crate::volume::{HeadRef, Volume};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Default)]
pub struct FsckReport {
    pub issues: Vec<String>,
    pub objects: usize,
    pub heads_ok: usize,
    pub pages_ok: u64,
    pub pages_bad: u64,
    pub dirs_ok: usize,
    /// Уровень 2: свободно / занято / неучтено (блоков).
    pub free_blocks: u64,
    pub allocated_blocks: u64,
    pub unaccounted_blocks: u64,
    /// Записей каталога (ссылок «родитель, имя»).
    pub links: u64,
}

impl FsckReport {
    fn issue(&mut self, msg: String) {
        self.issues.push(msg);
    }
    pub fn healthy(&self) -> bool {
        self.issues.is_empty()
    }

    /// Текст отчёта для утилиты (по-русски, как спецификация).
    pub fn summary(&self) -> String {
        let mut s = format!(
            "объектов: {} (голов валидных: {}), каталогов: {}, записей ссылок: {}, страниц проверено: {}, повреждено: {}\n",
            self.objects, self.heads_ok, self.dirs_ok, self.links, self.pages_ok, self.pages_bad
        );
        if self.allocated_blocks > 0 || self.free_blocks > 0 {
            s.push_str(&format!(
                "аллокатор: занято {} блоков, свободно {}, неучтено {}\n",
                self.allocated_blocks, self.free_blocks, self.unaccounted_blocks
            ));
        }
        if self.issues.is_empty() {
            s.push_str("том цел\n");
        } else {
            s.push_str(&format!("проблем: {}\n", self.issues.len()));
            for i in &self.issues {
                s.push_str(&format!("  - {i}\n"));
            }
        }
        s
    }
}

/// fsck уровня 0 (§8.5): суперблокы, журнал, AG-заголовки, таблица
/// объектов, головы, каталоги; `deep` — полная проверка per-page CRC.
pub fn fsck_level0<D: BlockDevice>(dev: D, deep: bool) -> FsckReport {
    let mut rep = FsckReport::default();
    let mut dev = dev;
    check_superblocks(&mut dev, &mut rep);
    let mut vol = match Volume::mount(dev) {
        Ok(v) => v,
        Err(e) => {
            rep.issue(format!("mount: {e}"));
            return rep;
        }
    };
    check_mounted(&mut vol, deep, &mut rep);
    rep
}

/// fsck уровня 2: уровень 0 (deep) + сверка аллокатора и учёт блоков.
pub fn fsck_level2<D: BlockDevice>(dev: D) -> FsckReport {
    let mut rep = FsckReport::default();
    let mut dev = dev;
    check_superblocks(&mut dev, &mut rep);
    let mut vol = match Volume::mount(dev) {
        Ok(v) => v,
        Err(e) => {
            rep.issue(format!("mount: {e}"));
            return rep;
        }
    };
    check_mounted(&mut vol, true, &mut rep);
    check_allocator(&mut vol, &mut rep);
    rep
}

/// Проверки суперблоков (три копии, большинство, поколение, §8.3).
fn check_superblocks<D: BlockDevice>(dev: &mut D, rep: &mut FsckReport) {
    let mut buf = [0u8; BLK];
    let mut sbs = 0usize;
    let vol_guess = {
        if dev.read_block(0, &mut buf).is_ok() {
            match Superblock::parse(&buf) {
                Ok(sb) => {
                    sbs += 1;
                    sb.vol_blocks
                }
                Err(e) => {
                    rep.issue(format!("superblock A: {e}"));
                    dev.nblocks()
                }
            }
        } else {
            rep.issue("superblock A: нечитаем".into());
            dev.nblocks()
        }
    };
    let (_, c_lba, b_lba) = Superblock::copies(vol_guess);
    for lba in [c_lba, b_lba] {
        if lba == 0 || lba >= dev.nblocks() {
            rep.issue(format!("копия суперблока @{lba} вне устройства"));
            continue;
        }
        if dev.read_block(lba, &mut buf).is_ok() {
            match Superblock::parse(&buf) {
                Ok(_) => sbs += 1,
                Err(e) => rep.issue(format!("superblock @{lba}: {e}")),
            }
        }
    }
    if sbs == 0 {
        rep.issue("нет валидных копий суперблока".into());
    }
    if sbs < 2 {
        rep.issue(format!("валидных копий суперблока: {sbs}/3"));
    }
}

/// Проверки смонтированного тома (уровень 0 + deep).
fn check_mounted<D: BlockDevice>(vol: &mut Volume<D>, deep: bool, rep: &mut FsckReport) {
    let sb = vol.sb.clone();
    let mut buf = [0u8; BLK];

    // Журнал: HLJ1 и (после replay) пустое кольцо.
    if vol.dev.read_block(sb.journal_off, &mut buf).is_ok() {
        if let Err(e) = crate::format::superblock::journal_sb::JournalSb::parse(&buf) {
            rep.issue(format!("journal sb: {e}"));
        }
    } else {
        rep.issue("journal sb: нечитаем".into());
    }
    if vol.journal.head != vol.journal.tail {
        rep.issue(format!(
            "journal: после replay кольцо непусто ({}..{})",
            vol.journal.tail, vol.journal.head
        ));
    }

    // AG-заголовки.
    let ag0 = sb.journal_off + sb.journal_len;
    for i in 0..sb.ag_count as u64 {
        let base = ag0 + i * sb.ag_size;
        if base >= sb.vol_blocks {
            break;
        }
        match vol.dev.read_block(base, &mut buf) {
            Ok(_) => match crate::format::superblock::ag_header::AgHeader::parse(&buf, base) {
                Ok(h) => {
                    if h.ag_index != i as u32 {
                        rep.issue(format!("AG {i}: индекс в заголовке {}", h.ag_index));
                    }
                }
                Err(e) => rep.issue(format!("AG @{base}: {e}")),
            },
            Err(e) => rep.issue(format!("AG @{base}: {e}")),
        }
    }

    // Объекты: головы, каталоги, содержимое.
    let entries: Vec<(u64, u8)> = vol.obj_table().iter().map(|e| (e.oid, e.kind)).collect();
    rep.objects = entries.len();
    for &(oid, kind) in &entries {
        match vol.stat(oid) {
            Ok(st) => {
                rep.heads_ok += 1;
                if kind as u16 == KIND_FILE {
                    if let Ok(exts) = vol.extents_of(oid) {
                        if let Err(e) = check_extent_layout(&exts, st.size, sb.cluster_cap as u64) {
                            rep.issue(format!("объект {oid}: {e}"));
                        }
                    }
                }
            }
            Err(e) => rep.issue(format!("объект {oid}: {e}")),
        }
        if kind as u16 == KIND_DIR {
            match vol.readdir(oid) {
                Ok(es) => {
                    rep.dirs_ok += 1;
                    rep.links += es.len() as u64;
                    // Записи каталога обязаны ссылаться на живые объекты.
                    for e in &es {
                        if !entries.iter().any(|(o, _)| *o == e.oid) {
                            rep.issue(format!(
                                "каталог {oid}: запись '{}' → мёртвый oid {}",
                                String::from_utf8_lossy(&e.name),
                                e.oid
                            ));
                        }
                    }
                }
                Err(e) => rep.issue(format!("каталог {oid}: readdir: {e}")),
            }
        } else if deep {
            match vol.verify_file(oid) {
                Ok(vr) => {
                    rep.pages_ok += vr.pages_ok;
                    rep.pages_bad += vr.pages_bad.len() as u64;
                    for (lba, plen) in vr.pages_bad {
                        rep.issue(format!(
                            "объект {oid}: страница @{lba} CRC не сходится ({plen} байт) — E_CORRUPT"
                        ));
                    }
                }
                Err(e) => rep.issue(format!("объект {oid}: verify: {e}")),
            }
        }
    }

    // Зеркало термового индекса (0.4, §13): объект OID 5 —
    // сериализация HLI1. Порча — не авария тома (монтирование
    // перестроит и ремонт запишет заново), но отчёт честен.
    if let Ok(st) = vol.stat(OID_INDEX) {
        if st.size == 0 {
            rep.issue("индекс: зеркало пусто (первый барьер допишет)".into());
        } else if st.size <= INDEX_SERIALIZE_MAX as u64 {
            match vol.read_to_vec(OID_INDEX, 0, st.size) {
                Ok(bytes) => {
                    if let Err(e) = crate::index::TermIndex::parse(&bytes) {
                        rep.issue(format!("индекс: зеркало не разбирается: {e}"));
                    }
                }
                Err(e) => rep.issue(format!("индекс: чтение зеркала: {e}")),
            }
        } else {
            rep.issue(format!("индекс: зеркало {} Б сверх предела", st.size));
        }
    } else {
        rep.issue("индекс: объект-зеркало (OID 5) не читается".into());
    }
}

/// Сверка аллокатора (I4) и учёт блоков (уровень 2).
fn check_allocator<D: BlockDevice>(vol: &mut Volume<D>, rep: &mut FsckReport) {
    use crate::format::agtree::{AgTreeNode, SortMode};
    use crate::format::superblock::ag_header::AgHeader;
    let sb = vol.sb.clone();
    let mut buf = [0u8; BLK];

    // Занятые интервалы: загрузочная зона, журнал, острова SB, заголовки и
    // узлы деревьев AG, цепочка HLT1, головы/HLP1, HLD1, группы данных.
    let mut alloc_iv: Vec<(u64, u64)> = Vec::new();
    alloc_iv.push((0, sb.journal_off)); // суперблок A + резерв
    alloc_iv.push((sb.journal_off, sb.journal_len)); // журнал
    let (_, c_lba, b_lba) = Superblock::copies(sb.vol_blocks);
    alloc_iv.push((c_lba, 1));
    alloc_iv.push((b_lba, 1));

    let ag0 = sb.journal_off + sb.journal_len;
    let mut ag_total: u64 = 0;
    let mut free_iv: Vec<(u64, u64)> = Vec::new();
    for i in 0..sb.ag_count as u64 {
        let base = ag0 + i * sb.ag_size;
        if base >= sb.vol_blocks {
            break;
        }
        ag_total += (base + sb.ag_size).min(sb.vol_blocks) - base;
        vol.dev.read_block(base, &mut buf).ok();
        match AgHeader::parse(&buf, base) {
            Ok(h) => {
                alloc_iv.push((base, 1));
                for (root, mode, collect_free) in [
                    (h.free_root, SortMode::ByLba, true),
                    (h.free_size_root, SortMode::BySize, false),
                ] {
                    if root == 0 {
                        continue;
                    }
                    let mut stack = alloc::vec![root];
                    let mut hops = 0u64;
                    while let Some(lba) = stack.pop() {
                        hops += 1;
                        if hops > 65536 {
                            rep.issue("AG tree: слишком большое".into());
                            break;
                        }
                        if vol.dev.read_block(lba, &mut buf).is_err() {
                            rep.issue(format!("AG tree: узел @{lba} нечитаем"));
                            continue;
                        }
                        match AgTreeNode::parse(&buf, lba, mode) {
                            Ok(n) => {
                                alloc_iv.push((lba, 1));
                                if n.leaf {
                                    if collect_free {
                                        free_iv.extend(n.leaf_recs.iter().map(|&(l, len)| (l, len)));
                                    }
                                } else {
                                    for &((_, _), child) in &n.int_recs {
                                        stack.push(child);
                                    }
                                }
                            }
                            Err(e) => rep.issue(format!("AG tree @{lba}: {e}")),
                        }
                    }
                }
            }
            Err(e) => rep.issue(format!("AG @{base}: {e}")),
        }
    }

    // Таблица объектов: цепочка HLT1.
    let mut lba = sb.obj_root;
    let mut hops = 0;
    while lba != 0 && hops < 4096 {
        hops += 1;
        if vol.dev.read_block(lba, &mut buf).is_err() {
            rep.issue(format!("HLT1 @{lba}: нечитаем"));
            break;
        }
        if crate::format::get_u32(&buf, 0) != MAGIC_HLT1 {
            rep.issue(format!("HLT1 @{lba}: не HLT1"));
            break;
        }
        alloc_iv.push((lba, 1));
        lba = crate::format::get_u64(&buf, 16);
    }

    // Головы, HLD1, данные.
    let cap = sb.cluster_cap as u64;
    for e in vol.obj_table().to_vec() {
        alloc_iv.push((e.head_block(), 1));
        let oid = e.oid;
        match vol.head_of(oid) {
            Ok(hr) => {
                if hr.kind() == KIND_DIR {
                    if let HeadRef::Full(h) = &hr {
                        if h.flags & HEAD_RESIDENT == 0 {
                            let mut l = h.ext_tree;
                            let mut hops = 0;
                            while l != 0 && hops < 4096 {
                                hops += 1;
                                if vol.dev.read_block(l, &mut buf).is_err() {
                                    rep.issue(format!("HLD1 @{l}: нечитаем"));
                                    break;
                                }
                                alloc_iv.push((l, 1));
                                l = crate::format::get_u64(&buf, 16);
                            }
                        }
                    }
                } else {
                    for ext in vol.extents_of(e.oid).unwrap_or_default() {
                        if ext.flags & (EXT_HOLE | EXT_UNWRITTEN) != 0 {
                            continue;
                        }
                        let n = Volume::<D>::extent_blocks_pub(&ext, cap);
                        alloc_iv.push((ext.lba, n));
                    }
                }
            }
            Err(e) => rep.issue(format!("голова {oid}: {e}")),
        }
    }

    // Сверка. Дубликаты одинаковых интервалов (блок HLP1 по трём записям
    // мини-голов) схлопываются; разные интервалы с общим LBA — ошибка.
    alloc_iv.sort_unstable();
    alloc_iv.dedup();
    free_iv.sort_by_key(|&(l, _)| l);
    rep.allocated_blocks = alloc_iv.iter().map(|&(_, n)| n).sum();
    rep.free_blocks = free_iv.iter().map(|&(_, n)| n).sum();
    for w in alloc_iv.windows(2) {
        if w[0].0 + w[0].1 > w[1].0 {
            rep.issue(format!(
                "занятые интервалы перекрываются: {}+{} и {}",
                w[0].0, w[0].1, w[1].0
            ));
        }
    }
    for w in free_iv.windows(2) {
        if w[0].0 + w[0].1 > w[1].0 {
            rep.issue(format!(
                "свободные отрезки перекрываются (двойное освобождение): {}+{} и {}",
                w[0].0, w[0].1, w[1].0
            ));
        }
    }
    let mut i = 0usize;
    let mut j = 0usize;
    while i < alloc_iv.len() && j < free_iv.len() {
        let (al, an) = alloc_iv[i];
        let (fl, fn_) = free_iv[j];
        if al + an <= fl {
            i += 1;
        } else if fl + fn_ <= al {
            j += 1;
        } else {
            rep.issue(format!(
                "блоки заняты и свободны одновременно: {al}+{an} против {fl}+{fn_}"
            ));
            if al + an < fl + fn_ {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    // Неучтённое: занято-в-AG + свободно ≠ AG-всего.
    let allocated_in_ag = rep
        .allocated_blocks
        .saturating_sub(sb.journal_off + sb.journal_len);
    rep.unaccounted_blocks = ag_total.saturating_sub(allocated_in_ag + rep.free_blocks);
    if rep.unaccounted_blocks > 0 {
        rep.issue(format!("неучтено аллокатором блоков: {}", rep.unaccounted_blocks));
    }

    // Инвариант I7: одна ссылка (родитель, имя) на живой объект.
    let mut links: Vec<u64> = Vec::new();
    for e in vol.obj_table().to_vec() {
        if e.kind == KIND_DIR as u8 {
            if let Ok(es) = vol.readdir(e.oid) {
                links.extend(es.iter().map(|x| x.oid));
            }
        }
    }
    links.sort_unstable();
    for w in links.windows(2) {
        if w[0] == w[1] {
            rep.issue(format!("объект {} под несколькими именами — I7", w[0]));
        }
    }
}
