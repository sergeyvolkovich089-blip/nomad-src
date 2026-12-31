//! fsck (§8.5). Уровень 0: суперблоки, журнал, AG-заголовки, таблица
//! объектов, головы, каталоги (+deep: per-page CRC). Уровень 1 —
//! воспроизведение журнала при монтировании (§4.9). Уровень 2 (M2):
//! обход таблицы → головы → экстенты → кластеры, сверка аллокатора
//! (I4), учёт блоков, инвариант I7. Уровень 3 — M7.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::extents::Found;
use crate::format::dead::Dead;
use crate::format::extent::{pages_of, Extent, Place};
use crate::format::kv::Key;
use crate::format::objects::ObjEntry;
use crate::format::superblock::Superblock;
use crate::format::version::{GoneRec, LineRec};
use crate::err::{HlfsError, HlfsResult};
use crate::volume::{HeadRef, Volume};
use alloc::collections::{BTreeMap, BTreeSet};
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
    /// Удалённых файлов, чьё место освободит следующая запись на том.
    pub dying: u64,
    /// Экстентов, чьи страницы лежат не за своим заголовком.
    pub apart: u64,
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
        if self.dying > 0 {
            s.push_str(&format!("удалённых файлов и версий, чьё место освободит следующая запись: {}\n", self.dying));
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

/// Проверки смонтированного тома (уровень 0 + deep). Монтирование доиграло
/// журнал в память и ничего не записало: проверяется состояние, каким его
/// увидит любой следующий запуск.
fn check_mounted<D: BlockDevice>(vol: &mut Volume<D>, deep: bool, rep: &mut FsckReport) {
    let sb = vol.sb.clone();
    let mut buf = [0u8; BLK];

    if let Some(txn) = vol.log_damaged {
        rep.issue(format!(
            "журнал: зафиксированная транзакция {txn} испорчена — том в состоянии до неё"
        ));
    }
    if vol.losses > 0 {
        rep.issue(format!("журнал: записанное в {} файлов не на что наложить — страница или карта испорчена", vol.losses));
    }

    // AG-заголовки.
    let ag0 = sb.journal_off + sb.journal_len;
    for i in 0..sb.ag_count as u64 {
        let base = ag0 + i * sb.ag_size;
        if base >= sb.vol_blocks {
            break;
        }
        match vol.read_meta(base, &mut buf) {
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
    rep.dying += vol.obj_table().iter().filter(|e| e.dropping).count() as u64;
    for &(oid, kind) in &entries {
        if kind as u16 == KIND_DYING {
            // Имени нет, данные никому не нужны; блоки освободит первая
            // правка, если карта читается ([`check_allocator`]).
            rep.dying += 1;
            continue;
        }
        match vol.stat(oid) {
            Ok(_) => {
                rep.heads_ok += 1;
                if kind as u16 == KIND_FILE {
                    if let Err(e) = check_end(vol, oid) {
                        rep.issue(format!("объект {oid}: {e}"));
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

/// Карта покрывает файл, и в последней странице нет байтов за его концом:
/// рост файла показал бы их вместо нулей.
fn check_end<D: BlockDevice>(vol: &mut Volume<D>, oid: u64) -> HlfsResult<()> {
    let hr = vol.head_of(oid)?;
    if let HeadRef::Full(h) = &hr {
        if h.flags & HEAD_RESIDENT != 0 {
            return Ok(());
        }
        if !h.crooked.is_empty() {
            return Err(HlfsError::Corrupt("короткий кластер в середине файла: его можно прочитать и удалить".into()));
        }
    }
    let map = hr.map();
    let size = hr.size();
    let last = vol.extents_in(&map, map.pages.saturating_sub(1), map.pages)?.extents.pop();
    if let Some((_, e)) = last {
        let len = vol.last_page_len(oid, &e)?;
        if len > size - (pages_of(size) - 1) * BLK as u64 {
            return Err(HlfsError::Corrupt(format!("в последней странице {len} байт, а размер файла {size}")));
        }
    }
    Ok(())
}

/// Версии объекта (§4.6): головы, списки и сами файлы. Версия — это
/// состояние после неё без записанного позже и с тем, чего оно лишилось;
/// карта её головы обязана дать те же блоки. Возвращает страницы, которые
/// держат только версии, сколько у них всего блоков и сколько из них
/// закреплено.
fn check_versions<D: BlockDevice>(
    vol: &mut Volume<D>,
    e: &ObjEntry,
    now: &HeadRef,
    found: &Found,
    alloc_iv: &mut Vec<(u64, u64)>,
    rep: &mut FsckReport,
) -> HlfsResult<(Vec<Extent>, [u64; 2])> {
    let recs = vol.version_recs(e.oid)?;
    if recs.is_empty() && now.ver_last() == 0 {
        return Ok((Vec::new(), [0; 2]));
    }
    let mut kept = recs.len() as u64;
    let bad = |what: String| Err(HlfsError::Corrupt(what));
    let HeadRef::Full(now) = now else { return bad("у мини-головы".into()) };
    // Файл без имени теряет их с самой ранней.
    let gone = e.kind == KIND_DYING as u8;
    let mut states = Vec::with_capacity(recs.len() + 1);
    for (no, rec) in &recs {
        states.push((rec.flags & VER_DYING != 0, vol.version_head(e.oid, *no, rec)?));
        alloc_iv.push((rec.lba, 1));
    }
    if states.iter().any(|s| s.0) && !e.dropping && !gone {
        return bad("удаляются, а запись таблицы об этом молчит".into());
    }
    states.push((false, now.clone()));
    let mut held = Vec::new();
    // Блоки состояния: начало, сколько, когда записаны.
    let mut blocks: Vec<(u64, u64, u32)> = found.nodes.iter().map(|&(lba, born)| (lba, 1, born)).collect();
    let run = |e: &Extent| match e.place {
        Place::Group { at, .. } => Some((at, u64::from(e.pages), e.born)),
        Place::Hole => None,
    };
    blocks.extend(found.extents.iter().filter_map(|(_, e)| run(e)));
    for i in (0..states.len()).rev() {
        let (dying, head) = &states[i];
        let before = i.checked_sub(1).map_or(0, |i| recs[i].0);
        if head.ver_last != before && !(gone && before == 0) {
            return bad(format!("перед состоянием {} — {}, а не {before}", head.ver_cur + 1, head.ver_last));
        }
        if i + 1 < states.len() && !dying && !gone {
            let map = head.map();
            let own = vol.extents_in(&map, 0, map.pages)?;
            let own = own.nodes.iter().map(|&(lba, born)| (lba, 1, born)).chain(own.extents.iter().filter_map(|(_, e)| run(e)));
            if joined(own.collect()) != joined(blocks.clone()) {
                return bad(format!("блоки версии {} — не те, что за ней числятся", recs[i].0));
            }
        }
        let (dead, nodes) = vol.dead_of(head)?;
        alloc_iv.extend(nodes.into_iter().map(|lba| (lba, 1)));
        blocks.retain(|b| b.2 <= head.ver_last);
        for d in dead {
            kept += d.blocks();
            if d.born() > head.ver_last {
                return bad(format!("состояние {} держит за версией то, чего у неё не было: {d:?}", head.ver_cur + 1));
            }
            match d {
                Dead::Node { lba, born } => {
                    alloc_iv.push((lba, 1));
                    blocks.push((lba, 1, born));
                }
                Dead::Pages(run_of) => {
                    let wrong = vol.check_pages(e.oid, None, &run_of)?;
                    rep.pages_ok += u64::from(run_of.pages) - wrong.len() as u64;
                    rep.pages_bad += wrong.len() as u64;
                    for (lba, len) in wrong {
                        rep.issue(format!("объект {}: страница прежней версии @{lba} CRC не сходится ({len} байт) — E_CORRUPT", e.oid));
                    }
                    blocks.extend(run(&run_of));
                    held.push(run_of);
                }
            }
        }
    }
    // У файла без имени закреплённые версии уходят одна за другой.
    let pinned = recs.iter().any(|(_, r)| r.flags & (VER_PINNED | VER_DYING) == VER_PINNED);
    if now.ver_blocks != kept || now.pinned() != pinned && !gone {
        return bad(format!("держат блоков: {kept}, а в голове — {}; закреплённые: {pinned}", now.ver_blocks));
    }
    Ok((held, [kept, if now.pinned() { kept } else { 0 }]))
}

/// Прогоны по порядку, соседние — одним.
fn joined(mut runs: Vec<(u64, u64, u32)>) -> Vec<(u64, u64)> {
    runs.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(runs.len());
    for (lba, n, _) in runs {
        match out.last_mut() {
            Some((at, len)) if *at + *len == lba => *len += n,
            _ => out.push((lba, n)),
        }
    }
    out
}

/// Сверка аллокатора (I4), счётчиков групп (I8) и учёт блоков (уровень 2).
fn check_allocator<D: BlockDevice>(vol: &mut Volume<D>, rep: &mut FsckReport) {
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
    let ag_total = sb.vol_blocks.min(ag0 + sb.ag_count as u64 * sb.ag_size) - ag0;
    // Деревья сверены при загрузке (CRC, порядок, согласие двух деревьев) и
    // уже учли журнал: берём их из памяти, иначе не сойдётся ни один том,
    // которому ещё не сделали checkpoint.
    let (mut free_iv, nodes) = vol.alloc.layout();
    alloc_iv.extend(nodes.into_iter().chain(vol.table.blocks()).map(|lba| (lba, 1)));

    let mut recs = Vec::new();
    let walk = vol.kv_walk(|key, value| recs.push((key, value)));
    match walk {
        Ok(blocks) => alloc_iv.extend(blocks.into_iter().map(|lba| (lba, 1))),
        Err(e) => rep.issue(format!("дерево истории: {e}")),
    }
    // Блоков, которые держит только история.
    let mut kept = [0; 2];

    // Головы, HLD1, данные. Блок мини-голов и заголовок группы — на
    // нескольких владельцев: каждый такой считается один раз.
    let mut shared: Vec<u64> = Vec::new();
    // Заголовок группы → (объект, страниц всего, занято экстентами).
    let mut groups: BTreeMap<u64, (u64, u64, u64)> = BTreeMap::new();
    for e in vol.obj_table().to_vec() {
        let oid = e.oid;
        // Мимо `entry_of`: файлы без имени тоже занимают место.
        let hr = match vol.load_head(&e) {
            Ok(hr) => hr,
            Err(err) => {
                shared.push(e.lba);
                rep.issue(format!("голова {oid}: {err}"));
                continue;
            }
        };
        match &*hr {
            HeadRef::Full(_) => alloc_iv.push((e.lba, 1)),
            HeadRef::Mini(_) => shared.push(e.lba),
        }
        if hr.kind() == KIND_DIR {
            if let HeadRef::Full(h) = &*hr {
                if h.flags & HEAD_RESIDENT == 0 {
                    let mut l = h.ext_tree;
                    let mut hops = 0;
                    while l != 0 && hops < 4096 {
                        hops += 1;
                        if vol.read_meta(l, &mut buf).is_err() {
                            rep.issue(format!("HLD1 @{l}: нечитаем"));
                            break;
                        }
                        alloc_iv.push((l, 1));
                        l = crate::format::get_u64(&buf, 16);
                    }
                }
            }
            continue;
        }
        let map = hr.map();
        let mut extents = Vec::new();
        match &*hr {
            HeadRef::Full(h) if !h.crooked.is_empty() => extents.extend(h.crooked.iter().flat_map(|e| e.in_pages(h.cap))),
            _ => match vol.extents_in(&map, 0, map.pages) {
                Ok(found) => {
                    alloc_iv.extend(found.nodes.iter().map(|&(lba, _)| (lba, 1)));
                    extents.extend(found.extents.iter().map(|(_, e)| *e));
                    match check_versions(vol, &e, &hr, &found, &mut alloc_iv, rep) {
                        Ok((held, blocks)) => {
                            extents.extend(held);
                            kept = [kept[0] + blocks[0], kept[1] + blocks[1]];
                        }
                        Err(err) => rep.issue(format!("версии объекта {oid}: {err}")),
                    }
                }
                Err(err) => rep.issue(format!("карта объекта {oid}: {err}")),
            },
        }
        for ext in extents {
            if let Place::Group { lba, at, first, total } = ext.place {
                alloc_iv.push((at, ext.pages.into()));
                rep.apart += u64::from(at != lba + 1 + u64::from(first));
                let group = groups.entry(lba).or_insert((oid, total.into(), 0));
                group.2 += u64::from(ext.pages);
                if (group.0, group.1) != (oid, total.into()) {
                    rep.issue(format!("группа {lba}: у объектов {} и {oid} или с разной длиной", group.0));
                }
            }
        }
    }
    shared.sort_unstable();
    shared.dedup();
    alloc_iv.extend(shared.into_iter().chain(groups.keys().copied()).map(|lba| (lba, 1)));

    // Счётчики живых страниц: запись есть ровно у групп с потерями.
    let counted: BTreeMap<u64, u64> = vol.alloc.groups().into_iter().collect();
    for (&lba, &(oid, total, live)) in &groups {
        let says = counted.get(&lba).copied().unwrap_or(total);
        if says != live || (live == total) == counted.contains_key(&lba) {
            rep.issue(format!("группа {lba} объекта {oid}: живых страниц {live} из {total}, счётчик говорит {says}"));
        }
    }
    for lba in counted.keys().filter(|lba| !groups.contains_key(lba)) {
        rep.issue(format!("счётчик группы {lba}, которой нет"));
    }

    // Сверка: ни один интервал не занят дважды.
    alloc_iv.sort_unstable();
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
        // Каталог без имени ещё держит то, чего не отпустил.
        let dying = e.kind == KIND_DYING as u8 && vol.load_head(&e).is_ok_and(|hr| hr.kind() == KIND_DIR);
        if e.kind == KIND_DIR as u8 || dying {
            if let Ok(es) = vol.entries_of(&e) {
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
    check_history(vol, &recs, &links, kept, rep);
}

/// Записи истории (§4.6): у каждого объекта есть либо имя, либо ровно одна
/// запись о том, чьё он прошлое; у линии — ровно один документ; книга знает
/// всё место, которое история занимает.
fn check_history<D: BlockDevice>(vol: &mut Volume<D>, recs: &[(Key, Vec<u8>)], named: &[u64], [mut kept, mut pinned]: [u64; 2], rep: &mut FsckReport) {
    // Объект → запись о нём; линия → её файлы.
    let mut nameless: BTreeMap<u64, Key> = BTreeMap::new();
    let mut lines: BTreeSet<u64> = BTreeSet::new();
    let mut pinned_lines: BTreeSet<u64> = BTreeSet::new();
    for (key, value) in recs {
        let mut gone = None;
        let of = match key.kind {
            KV_VERSION | KV_RULE => {
                if vol.obj_index(key.a).is_none() {
                    rep.issue(format!("дерево истории: {key:?}, а объекта нет"));
                }
                continue;
            }
            KV_GONE => GoneRec::parse(value).map(|r| {
                let of = (key.seq, r.kind, r.blocks);
                gone = Some(r);
                of
            }),
            KV_LINE => {
                lines.insert(key.a);
                LineRec::parse(value).map(|r| (r.oid, KIND_FILE as u8, r.blocks))
            }
            _ => Err(HlfsError::Corrupt("запись неизвестного вида".into())),
        };
        let checked = of.and_then(|(oid, kind, blocks)| {
            let bad = |what: String| Err(HlfsError::Corrupt(what));
            kept += blocks;
            if let Some(other) = nameless.insert(oid, *key) {
                return bad(format!("об объекте {oid} есть и {other:?}"));
            }
            if named.binary_search(&oid).is_ok() {
                return bad(format!("у объекта {oid} есть имя"));
            }
            let oe = vol.entry_of(oid)?;
            let hr = vol.head_of(oid)?;
            if key.kind == KV_LINE && hr.pinned() {
                pinned += blocks;
                pinned_lines.insert(key.a);
            }
            let mut now = vol.blocks_of(&oe)?;
            if let Some(rec) = &gone {
                pinned += rec.pinned();
                if rec.forks != 0 {
                    if nameless.insert(rec.forks, *key).is_some() || named.binary_search(&rec.forks).is_ok() {
                        return bad(format!("форки {} объекта {oid} — ещё чьи-то", rec.forks));
                    }
                    vol.entry_of(rec.forks)?;
                }
                if !rec.uncounted {
                    let (all, holds) = vol.tree_cost([oid, rec.forks])?;
                    now = all;
                    // Наоборот бывает: закреплённую версию удалили уже из корзины.
                    if holds && !rec.held {
                        return bad(format!("объект {oid} хранит закреплённое, а запись о нём не знает"));
                    }
                }
            }
            if (oe.kind, now) != (kind, blocks) {
                return bad(format!("объект {oid} вида {}, блоков {now}, а в записи — {kind} и {blocks}", oe.kind));
            }
            let line = hr.line_of(oid);
            if key.kind == KV_LINE && (line, u64::from(hr.number()?)) != (key.a, key.seq) {
                return bad(format!("объект {oid} — состояние {} линии {line}", hr.number()?));
            }
            Ok(())
        });
        if let Err(e) = checked {
            rep.issue(format!("дерево истории: {key:?}: {e}"));
        }
    }
    let mut documents: BTreeMap<u64, u64> = BTreeMap::new();
    for e in vol.obj_table().to_vec() {
        let dying = e.kind == KIND_DYING as u8;
        let of_line = nameless.get(&e.oid).is_some_and(|key| key.kind == KV_LINE);
        if e.oid > OID_INDEX && !dying && !nameless.contains_key(&e.oid) && named.binary_search(&e.oid).is_err() {
            rep.issue(format!("объект {} без имени, и история о нём не знает", e.oid));
        }
        // Файл без имени отпускает линию, когда её записей не останется.
        if !of_line && (!dying || e.dropping) {
            if let Ok(hr) = vol.load_head(&e) {
                if hr.line() != 0 {
                    *documents.entry(hr.line()).or_default() += 1;
                    if pinned_lines.contains(&hr.line()) && !hr.holds() {
                        rep.issue(format!("в линии {} есть закреплённое, а документ {} о нём не знает", hr.line(), e.oid));
                    }
                }
            }
        }
    }
    for (line, n) in documents.iter().filter(|(_, n)| **n > 1) {
        rep.issue(format!("линию {line} продолжают {n} файла"));
    }
    for line in lines.iter().filter(|line| !documents.contains_key(line)) {
        rep.issue(format!("у линии {line} нет документа"));
    }
    if (vol.ledger.kept, vol.ledger.pinned) != (kept, pinned) {
        rep.issue(format!("история держит блоков: {kept}, закреплено {pinned}, а в книге — {} и {}", vol.ledger.kept, vol.ledger.pinned));
    }
}
