//! Записи, которые ждут в памяти — отложенное выделение (§4.8, 0.6).
//!
//! Запись в файл не идёт на диск сразу: тронутые страницы копятся у
//! объекта. Дописывания уходят целыми группами кластеров, перезаписи
//! вразброс — группами до 126 одиночных страниц под одним заголовком, и
//! карта файла правится один раз на группу. Без этого запись одной страницы
//! стоила бы заголовка на каждую, а файл, переписанный вразброс, занимал бы
//! вдвое больше места.
//!
//! Видимость: [`Volume::read`] и [`Volume::stat`] видят ждущее. На диск —
//! в открытую транзакцию — оно уходит, когда его у файла набралось на
//! группу (или записей — [`WRITES_MAX`]), когда все файлы вместе держат
//! больше [`PENDING_BUDGET`], перед другой операцией над тем же объектом, с
//! закрытием последнего дескриптора ([`Volume::release`] — его зовёт
//! бэкенд) и перед каждой фиксацией.
//!
//! **Порядок (НФТ-3).** Фиксация забирает всё, что ждёт, у всех файлов:
//! после обрыва видно состояние тома между двумя операциями, а не новое
//! имя без старых байт. Поэтому под ждущее держится место — блоки и
//! кольцо ([`Owed`]): операция, которой рядом с ним тесно, сперва
//! отправляет его, а запись, под которую места не обещать, идёт сразу. Тем
//! же обещанием `ENOSPC` приходит той записи, которой не хватило места.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::extents::{Map, MapLimits, Piece};
use crate::format::extent::{pages_of, Place};
use crate::volume::{HeadRef, Volume};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// Сколько байт ждут в памяти, прежде чем самый большой файл пойдёт на диск.
pub const PENDING_BUDGET: usize = 16 << 20;

/// Сколько записей ждут в одном файле. Перезапись одной страницы места не
/// прибавляет, а число ждущих — часть версии файла, и у `srv-fs` на него
/// 24 бита.
pub const WRITES_MAX: u32 = 1 << 16;

const PAGE: u64 = BLK as u64;

/// Сколько места надо ждущему, когда оно пойдёт на диск, — верхние границы.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub(crate) struct Owed {
    pub(crate) files: usize,
    /// Страниц и кусков, которыми они лежат в файле.
    pages: usize,
    runs: usize,
    /// Тронутых узлов карт.
    nodes: usize,
    /// Прежних экстентов, которые потеряют страницы.
    old: usize,
}

impl Owed {
    fn add(&mut self, o: &Owed) {
        self.files += o.files;
        self.pages += o.pages;
        self.runs += o.runs;
        self.nodes += o.nodes;
        self.old += o.old;
    }

    fn sub(&mut self, o: &Owed) {
        self.files -= o.files;
        self.pages -= o.pages;
        self.runs -= o.runs;
        self.nodes -= o.nodes;
        self.old -= o.old;
    }

    /// Прогонов под данные: у почти полного тома они по странице, а
    /// заголовок — на каждые 16 страниц.
    pub(crate) fn takes(&self) -> usize {
        self.pages + self.heads()
    }

    /// Заголовков групп.
    pub(crate) fn heads(&self) -> usize {
        self.pages / 16 + self.files
    }

    /// Новых узлов карт: каждый тронутый может поделиться, а добавленные
    /// экстенты заполняют новые хотя бы наполовину.
    fn grown(&self, limits: &MapLimits) -> usize {
        debug_assert!(limits.head <= limits.leaf, "голова, которая не помещается в лист");
        let half = (limits.leaf.min(limits.inner) / 2).max(1);
        self.nodes + 2 * (2 * self.runs + self.pages).div_ceil(half) + 2 * self.files
    }

    /// Образов в кольце, кроме деревьев AG и таблицы объектов.
    pub(crate) fn images(&self, limits: &MapLimits) -> usize {
        self.nodes + self.grown(limits) + self.files
    }

    pub(crate) fn records(&self, limits: &MapLimits) -> usize {
        self.takes() + self.grown(limits) + self.nodes + 3 * self.old + self.files
    }

    /// Свободных блоков, вместе с ростом запаса деревьев AG.
    pub(crate) fn blocks(&self, limits: &MapLimits) -> u64 {
        if self.files == 0 {
            return 0;
        }
        let takes = self.takes() + self.grown(limits) + self.files;
        (takes + (3 * takes + 14 * self.old) / 64 + 2) as u64
    }
}

/// Ждущие записи одного файла.
#[derive(Debug, Default)]
pub(crate) struct Pending {
    /// Размер файла вместе с ждущим.
    pub(crate) size: u64,
    /// Страницы: первая → байты подряд. Прогоны не пересекаются, а не
    /// кратен странице только тот, которым кончается файл.
    runs: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
    /// Записей: каждая — видимое изменение версии.
    pub(crate) writes: u32,
    /// Файл уже растёт: конец его карты учтён.
    grows: bool,
    owed: Owed,
    /// Узлы карты, которые придётся править.
    nodes: BTreeSet<u64>,
    /// AG → прежних экстентов в ней, которые потеряют страницы.
    old: BTreeMap<usize, usize>,
    /// Прежние группы: сколько в них останется живых страниц, и те, где их
    /// осталось так мало, что пора освободить и заголовок.
    left: BTreeMap<u64, u64>,
    sparse: Vec<(u64, u16)>,
}

/// Чем запись прибавит к обещанному.
#[derive(Default)]
struct More {
    owed: Owed,
    nodes: Vec<u64>,
    /// AG прежних экстентов, по одной на экстент.
    old: Vec<usize>,
    /// Группа, страниц в ней всего и сколько из них она потеряет.
    hits: Vec<(u64, u16, u64)>,
}

/// Куда деться записи.
enum Verdict {
    Accepted,
    /// Ждать ей нельзя: сразу на диск.
    Direct,
    /// Ждущему всех файлов вместе с ней тесно.
    NoRoom,
}

impl Pending {
    /// Прогон, в котором лежит страница, и страница за ним.
    fn run_of(&self, page: u64) -> Option<(u64, u64)> {
        let (&first, run) = self.runs.range(..=page).next_back()?;
        let end = first + pages_of(run.len() as u64);
        (page < end).then_some((first, end))
    }

    /// Начало следующего прогона, но не дальше `b`.
    fn next_run(&self, page: u64, b: u64) -> u64 {
        self.runs.range(page..).next().map_or(b, |(&p, _)| p.min(b))
    }

    /// Куски `[a, b)`, страниц которых здесь нет.
    fn missing(&self, a: u64, b: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut at = a;
        while at < b {
            at = match self.run_of(at) {
                Some((_, end)) => end,
                None => {
                    out.push((at, self.next_run(at, b)));
                    self.next_run(at, b)
                }
            };
        }
        out
    }

    /// Положить байты с `off`; `edges` — прежние байты страниц, которых
    /// здесь ещё нет: до записи и после неё.
    fn put(&mut self, off: u64, data: &[u8], edges: &[Vec<u8>; 2]) {
        let end = off + data.len() as u64;
        let (first, last) = (off / PAGE, pages_of(end));
        let mut at = first;
        while at < last {
            let known = self.run_of(at);
            let to = known.map_or_else(|| self.next_run(at, last), |(_, next)| next.min(last));
            let new = &data[((at * PAGE).max(off) - off) as usize..((to * PAGE).min(end) - off) as usize];
            match known {
                Some((p, _)) => {
                    let run = self.runs.get_mut(&p).expect("прогон найден");
                    let from = ((at * PAGE).max(off) - p * PAGE) as usize;
                    if run.len() < from + new.len() {
                        self.bytes += from + new.len() - run.len();
                        run.resize(from + new.len(), 0);
                    }
                    run[from..from + new.len()].copy_from_slice(new);
                }
                None => {
                    // Продолжение прогона — к нему: дописывание растит один
                    // буфер.
                    let left = self.runs.range(..at).next_back();
                    let p = left.filter(|(&p, r)| p * PAGE + r.len() as u64 == at * PAGE).map_or(at, |(&p, _)| p);
                    let run = self.runs.entry(p).or_default();
                    let len = run.len();
                    if at == first {
                        run.extend_from_slice(&edges[0]);
                    }
                    run.extend_from_slice(new);
                    if to == last {
                        run.extend_from_slice(&edges[1]);
                    }
                    self.bytes += run.len() - len;
                }
            }
            at = to;
        }
        self.size = self.size.max(end);
        self.writes = self.writes.wrapping_add(1);
    }

    /// Всё по порядку; соседние прогоны — одним.
    fn joined(self) -> Vec<(u64, Vec<u8>)> {
        let mut out: Vec<(u64, Vec<u8>)> = Vec::with_capacity(self.runs.len());
        for (page, run) in self.runs {
            match out.last_mut() {
                Some((p, last)) if *p * PAGE + last.len() as u64 == page * PAGE => last.extend_from_slice(&run),
                _ => out.push((page, run)),
            }
        }
        out
    }
}

impl<D: BlockDevice> Volume<D> {
    /// Запись (§5): в память, если под неё можно обещать место; иначе —
    /// транзакция сразу, после ждущего у этого же файла.
    pub fn write(&mut self, oid: u64, off: u64, data: &[u8]) -> HlfsResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        if !self.accept(oid, off, data)? {
            self.settle(oid)?;
            return self.write_direct(oid, off, data);
        }
        self.evacuate(oid);
        self.changes += 1;
        // Индекс (§13): чтение уже видит байты — термам быть; в зеркало
        // они не попадут, пока байты не на диске.
        self.index.note_write(oid);
        let p = &self.pending[&oid];
        let often = p.writes >= WRITES_MAX;
        if often || p.bytes >= group_pages(self.sb.cluster_cap) * BLK {
            self.flush(oid, often)?;
        }
        if self.pending_bytes > PENDING_BUDGET {
            if let Some(largest) = self.pending.iter().max_by_key(|(_, p)| p.bytes).map(|(&o, _)| o) {
                self.flush_noted(largest)?;
            }
        }
        self.settle_log()
    }

    /// Принять запись в память; `false` — ей идти сразу. Тесно — всё
    /// ждущее уходит в открытую транзакцию, а если поможет и checkpoint, то
    /// и он: место, освобождённое прежними записями, отдаёт только он.
    fn accept(&mut self, oid: u64, off: u64, data: &[u8]) -> HlfsResult<bool> {
        if self.grouped || self.poisoned || oid <= OID_INDEX {
            return Ok(false);
        }
        self.writable()?;
        let mut verdict = self.try_accept(oid, off, data)?;
        if matches!(verdict, Verdict::NoRoom) {
            self.settle_all()?;
            if self.worth_checkpoint() {
                self.checkpoint(SB_DIRTY)?;
            }
            verdict = self.try_accept(oid, off, data)?;
        }
        Ok(matches!(verdict, Verdict::Accepted))
    }

    /// Checkpoint освободит столько, что следующий понадобится не скоро. Без
    /// него ждущему доставалось бы всё меньше места, а группам — страниц.
    fn worth_checkpoint(&self) -> bool {
        let ring = self.log.used() + self.log.free();
        self.log.used() > ring / 4 || self.alloc.held_blocks() > (self.alloc.data_blocks() / 2).max(AG_RESERVE_BLOCKS)
    }

    fn try_accept(&mut self, oid: u64, off: u64, data: &[u8]) -> HlfsResult<Verdict> {
        let hr = self.load_head(&self.entry_of(oid)?)?;
        let odd = matches!(&*hr, HeadRef::Full(h) if !h.crooked.is_empty());
        let size = self.pending.get(&oid).map_or(hr.size(), |p| p.size);
        let end = off.saturating_add(data.len() as u64);
        if hr.kind() != KIND_FILE || hr.ver_cur() != 0 || odd || off > size || end > MAX_FILE_BYTES {
            return Ok(Verdict::Direct);
        }
        let (first, last) = (off / PAGE, pages_of(end));
        let missing = match self.pending.get(&oid) {
            Some(p) => p.missing(first, last),
            None => alloc::vec![(first, last)],
        };
        let mut edges = [Vec::new(), Vec::new()];
        if let (Some(&(from, _)), Some(&(_, to))) = (missing.first(), missing.last()) {
            // Прежние байты краёв и карта этих страниц читаются здесь:
            // испорченное — ошибка той записи, что на него попала.
            let before = if from == first { first * PAGE..off } else { 0..0 };
            let after = if to == last { end..(last * PAGE).min(size).max(end) } else { 0..0 };
            for (edge, range) in edges.iter_mut().zip([before, after]) {
                if !range.is_empty() {
                    *edge = alloc::vec![0; (range.end - range.start) as usize];
                    self.read_stored(oid, range.start, edge)?;
                }
            }
            let more = self.more(oid, &hr, &missing, end > hr.size())?;
            if !self.charge(oid, size, more) {
                return Ok(Verdict::NoRoom);
            }
        }
        let p = self.pending.get_mut(&oid).expect("учтён");
        let bytes = p.bytes;
        p.put(off, data, &edges);
        p.grows |= end > hr.size();
        self.pending_bytes += p.bytes - bytes;
        Ok(Verdict::Accepted)
    }

    /// Что прибавится, если страницы `ranges` файла станут ждать. Файл,
    /// который растёт, правит конец карты и может забрать к себе мелкие
    /// группы перед ним ([`Volume::join_start`]).
    fn more(&mut self, oid: u64, hr: &HeadRef, ranges: &[(u64, u64)], grows: bool) -> HlfsResult<More> {
        let map = &hr.map();
        let mut more = More::default();
        let known = self.pending.get(&oid).map(|p| p.grows);
        more.owed.files = usize::from(known.is_none());
        more.owed.runs = ranges.len() + more.owed.files;
        more.owed.pages = ranges.iter().map(|(a, b)| b - a).sum::<u64>() as usize;
        let ends = |v: u64| v.min(map.pages);
        for &(a, b) in ranges {
            self.look_at(map, (ends(a), ends(b)), &mut more)?;
        }
        let hits = more.hits.len();
        if grows && known != Some(true) && map.pages > 0 {
            let [unit, _] = self.join_units();
            let from = (map.pages - 1).min(hr.size() / PAGE / unit * unit);
            if self.look_at(map, (from, map.pages), &mut more)? > 1 {
                more.owed.pages += (map.pages - from) as usize;
            }
        }
        more.hits.truncate(hits);
        if let Some(p) = self.pending.get(&oid) {
            more.nodes.retain(|n| !p.nodes.contains(n));
        }
        more.nodes.sort_unstable();
        more.nodes.dedup();
        more.owed.nodes = more.nodes.len();
        more.owed.old = more.old.len();
        Ok(more)
    }

    /// Прежние экстенты страниц `[a, b)` и узлы до них; возвращает, сколько
    /// экстентов.
    fn look_at(&mut self, map: &Map<'_>, (a, b): (u64, u64), more: &mut More) -> HlfsResult<usize> {
        if a >= b {
            return Ok(0);
        }
        let found = self.extents_in(map, a, b)?;
        more.nodes.extend(found.nodes);
        for (page, e) in &found.extents {
            if let Place::Group { lba, at, total, .. } = e.place {
                more.old.push(self.alloc.ag_of(at));
                more.hits.push((lba, total, (page + u64::from(e.pages)).min(b) - (*page).max(a)));
            }
        }
        Ok(found.extents.len())
    }

    /// Обещать место; `false` — его нет, и ничего не изменилось.
    fn charge(&mut self, oid: u64, size: u64, more: More) -> bool {
        self.owed.add(&more.owed);
        more.old.iter().for_each(|&ag| self.alloc.owe(ag, 1));
        if !self.owed_fits() {
            self.owed.sub(&more.owed);
            more.old.iter().for_each(|&ag| self.alloc.owe(ag, -1));
            return false;
        }
        if self.pending.is_empty() {
            self.pending_born = self.wall_ns;
        }
        let few = self.few_left();
        let p = self.pending.entry(oid).or_insert_with(|| Pending { size, ..Pending::default() });
        p.owed.add(&more.owed);
        p.nodes.extend(more.nodes);
        more.old.iter().for_each(|&ag| *p.old.entry(ag).or_default() += 1);
        for (lba, total, n) in more.hits {
            // Каждую — один раз: когда мало стало или когда о ней узнали.
            let before = p.left.get(&lba).copied();
            let left = before.unwrap_or_else(|| self.alloc.group(lba).unwrap_or(total.into())).saturating_sub(n);
            p.left.insert(lba, left);
            if (1..=few).contains(&left) && before.is_none_or(|b| b > few) {
                p.sparse.push((lba, total));
            }
        }
        true
    }

    /// Сколько живых страниц в группе — уже мало. Заголовок занимает блок,
    /// пока жива хоть одна, и у файла, который переписывают вразброс, таких
    /// заголовков набирается 4% его размера. Пока места много, пусть; чем
    /// его меньше, тем раньше последние страницы группы переезжают.
    fn few_left(&self) -> u64 {
        let (free, total) = (self.alloc.data_blocks() + self.alloc.held_blocks(), self.alloc.total_blocks());
        match free * 100 / total.max(1) {
            0 => 64,
            1 => 32,
            2..=3 => 16,
            4..=7 => 8,
            _ => 0,
        }
    }

    /// Забрать к ждущим последние страницы групп, которым осталось немного:
    /// вместе с ними освободится и заголовок. Не вышло — страницы остаются,
    /// где были, а запись, ради которой их трогали, уже принята.
    fn evacuate(&mut self, oid: u64) {
        while let Some((lba, total)) = self.pending.get_mut(&oid).and_then(|p| p.sparse.pop()) {
            let Ok(hr) = self.entry_of(oid).and_then(|oe| self.load_head(&oe)) else { return };
            let Ok(group) = self.known_group(oid, lba, total) else { continue };
            for entry in &group.entries {
                let a = entry.logical_off / PAGE;
                let Ok(found) = self.extents_in(&hr.map(), a, a + entry.pages()) else { break };
                for (page, e) in found.extents {
                    if e.lba() != lba {
                        continue;
                    }
                    let (from, to) = (page.max(a), (page + u64::from(e.pages)).min(a + entry.pages()));
                    for (from, to) in self.pending[&oid].missing(from, to) {
                        let mut bytes = alloc::vec![0; ((to * PAGE).min(hr.size()) - from * PAGE) as usize];
                        let moved = self.read_stored(oid, from * PAGE, &mut bytes).and_then(|()| self.try_accept(oid, from * PAGE, &bytes));
                        if !matches!(moved, Ok(Verdict::Accepted)) {
                            return;
                        }
                    }
                }
            }
        }
    }

    /// Снять файл с ожидания вместе с обещанным ему местом.
    fn unpend(&mut self, oid: u64) -> Option<Pending> {
        let p = self.pending.remove(&oid)?;
        self.pending_bytes -= p.bytes;
        self.owed.sub(&p.owed);
        p.old.iter().for_each(|(&ag, &n)| self.alloc.owe(ag, -(n as isize)));
        Some(p)
    }

    /// Ждущее файла — в открытую транзакцию: целиком (`whole`) или без
    /// остатка дописываний за последней границей кластера.
    fn flush(&mut self, oid: u64, whole: bool) -> HlfsResult<()> {
        let Some(p) = self.unpend(oid) else { return Ok(()) };
        if !self.obj_index(oid).is_some_and(|i| self.objs[i].kind == KIND_FILE as u8) {
            // Объекта больше нет: ждать нечему.
            return Ok(());
        }
        let (size, writes, grows) = (p.size, p.writes, p.grows);
        let mut runs = p.joined();
        let mut rest = None;
        let edge = size / u64::from(self.sb.cluster_cap) * (u64::from(self.sb.cluster_cap) / PAGE);
        if let Some((page, run)) = runs.last_mut().filter(|(page, _)| !whole && grows && *page < edge) {
            let tail = run.split_off(((edge - *page) * PAGE) as usize);
            rest = (!tail.is_empty()).then_some((edge, tail));
        }
        // Фиксировать, пока файл на диске не весь, рано.
        let outer = core::mem::replace(&mut self.settling, true);
        let pieces: Vec<Piece<'_>> = runs.iter().map(|(page, run)| (*page, &run[..])).collect();
        let r = self.write_pieces(oid, &pieces);
        self.settling = outer;
        let kept = match &r {
            Ok(()) => {
                self.log.open.born_ns = match (self.log.open.born_ns, self.pending_born) {
                    (0, born) | (born, 0) => born,
                    (a, b) => a.min(b),
                };
                self.note_content(oid);
                rest.map(|r| (alloc::vec![r], 0))
            }
            // Карта файла испорчена: этих байт на диске не будет.
            Err(HlfsError::Corrupt(_)) => None,
            // Их уже приняли: ждут дальше.
            Err(_) => Some((runs.into_iter().chain(rest).collect(), writes)),
        };
        if let Some((runs, writes)) = kept {
            self.pend_again(oid, size, runs, writes);
        }
        r
    }

    /// Вернуть в ожидание то, что на диск не легло. Место ему уже обещали.
    fn pend_again(&mut self, oid: u64, size: u64, runs: Vec<(u64, Vec<u8>)>, writes: u32) {
        let ranges: Vec<(u64, u64)> = runs.iter().map(|(p, r)| (*p, p + pages_of(r.len() as u64))).collect();
        let hr = self.entry_of(oid).and_then(|oe| self.load_head(&oe));
        // Не прочлась карта — скажет следующий сброс.
        let more = hr.and_then(|hr| self.more(oid, &hr, &ranges, true)).unwrap_or_default();
        self.owed.add(&more.owed);
        more.old.iter().for_each(|&ag| self.alloc.owe(ag, 1));
        let mut p = Pending { size, writes, grows: true, owed: more.owed, ..Pending::default() };
        p.nodes.extend(more.nodes);
        more.old.iter().for_each(|&ag| *p.old.entry(ag).or_default() += 1);
        p.bytes = runs.iter().map(|(_, r)| r.len()).sum();
        p.runs = runs.into_iter().collect();
        self.pending_bytes += p.bytes;
        self.pending.insert(oid, p);
    }

    /// Сброс файла не по просьбе его владельца: испорченная карта чужой
    /// операции не помеха, о ней узнает тот, кто спросит об этом файле.
    pub(crate) fn flush_noted(&mut self, oid: u64) -> HlfsResult<()> {
        match self.flush(oid, true) {
            Err(e @ HlfsError::Corrupt(_)) => {
                self.lost.insert(oid, e);
                self.losses += 1;
                Ok(())
            }
            r => r,
        }
    }

    /// Последний дескриптор файла закрыт: ждущее — в открытую транзакцию. Об
    /// ошибке спросить уже некому: не лёгшее ждёт барьера в памяти, а
    /// пропавшее записано в `lost`.
    pub fn release(&mut self, oid: u64) {
        if self.pending.contains_key(&oid) {
            let _ = self.flush_noted(oid).and_then(|()| self.settle_log());
        }
    }

    /// Пропало ли принятое у файла (`None` — у любого): ошибка — один раз,
    /// тому, кто спросил, обычно после барьера.
    pub fn told(&mut self, oid: Option<u64>) -> HlfsResult<()> {
        let lost = match oid {
            Some(oid) => self.lost.remove(&oid),
            None => core::mem::take(&mut self.lost).into_values().next(),
        };
        lost.map_or(Ok(()), Err)
    }

    /// Ждущее одного файла — в открытую транзакцию (другая операция над
    /// ним); ошибка — ответ тому, кто её затеял.
    pub fn settle(&mut self, oid: u64) -> HlfsResult<()> {
        if self.pending.contains_key(&oid) {
            self.flush(oid, true)?;
            self.settle_log()?;
        }
        self.told(Some(oid))
    }

    /// Всё, что ждёт, — в открытую транзакцию.
    pub fn settle_all(&mut self) -> HlfsResult<()> {
        let outer = core::mem::replace(&mut self.settling, true);
        let oids: Vec<u64> = self.pending.keys().copied().collect();
        let r = oids.into_iter().try_for_each(|oid| self.flush_noted(oid));
        self.settling = outer;
        r
    }

    /// Ждущее удалённого объекта больше никому не нужно.
    pub(crate) fn drop_pending(&mut self, oid: u64) {
        self.unpend(oid);
        self.lost.remove(&oid);
    }

    /// Чтение поверх ждущего; `false` — у файла ничего не ждёт.
    pub(crate) fn read_pending(&mut self, oid: u64, off: u64, out: &mut [u8]) -> HlfsResult<bool> {
        let Some(p) = self.pending.get(&oid) else { return Ok(false) };
        let end = off.checked_add(out.len() as u64).filter(|&end| end <= p.size).ok_or(HlfsError::Range)?;
        let last = pages_of(end);
        let stored = if off < end { p.missing(off / PAGE, last) } else { Vec::new() };
        for (&page, run) in p.runs.range(..last).rev() {
            let (from, to) = ((page * PAGE).max(off), (page * PAGE + run.len() as u64).min(end));
            if page * PAGE + run.len() as u64 <= off {
                break;
            }
            out[(from - off) as usize..(to - off) as usize].copy_from_slice(&run[(from - page * PAGE) as usize..(to - page * PAGE) as usize]);
        }
        for (a, b) in stored {
            let (from, to) = ((a * PAGE).max(off), (b * PAGE).min(end));
            self.read_stored(oid, from, &mut out[(from - off) as usize..(to - off) as usize])?;
        }
        Ok(true)
    }
}
