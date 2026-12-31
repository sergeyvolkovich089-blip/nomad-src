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
//!
//! **Мелкое с `fsync`.** Забрать — не значит разложить по местам. Байты,
//! которых мало, фиксация кладёт в кольцо как есть
//! ([`crate::format::log::Record::Bytes`]) вместе с метаданными: новых
//! блоков данных в транзакции нет, и ей хватает одного `FLUSH`. Сами
//! страницы ждут дальше и уходят на диск группой, как и без `fsync`. Файл,
//! чьи байты в кольце ([`Volume::logged`]), с него снимает запись «байты на
//! месте» — в той же транзакции, что и его новая карта; checkpoint
//! освобождает кольцо, поэтому перед ним на места уходит всё.
//! Монтирование кладёт байты из кольца обратно в память ([`Volume::recall`]).

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::extents::{Map, MapLimits, Piece};
use crate::format::dead::DEAD_INLINE;
use crate::format::extent::{pages_of, Place};
use crate::format::log::{poses, Record, BYTES_HDR};
use crate::log::Open;
use crate::volume::{HeadRef, Volume};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// Сколько байт ждут в памяти, прежде чем самый большой файл пойдёт на диск.
pub const PENDING_BUDGET: usize = 16 << 20;

/// Сколько записей ждут в одном файле. Перезапись одной страницы места не
/// прибавляет, а число ждущих — часть версии файла, и у `srv-fs` на него
/// 24 бита.
pub const WRITES_MAX: u32 = 1 << 16;

/// Сколько байт одна фиксация кладёт в кольцо вместо мест. Они пишутся
/// дважды, зато без второго `FLUSH`, а страницы собираются в полные группы.
/// Измерено на случайных страницах: до 12 на `fsync` блоков пишется меньше,
/// чем прямо на места, при 25 — на 8% больше, при 32 (это предел) — на 12%.
pub const LOGGED_MAX: usize = 128 << 10;

/// Сколько файлов с байтами в кольце ждут и закрытыми, прежде чем все они
/// вместе уйдут на места.
const LOGGED_FILES: usize = 256;

/// Кусок длиннее идёт на место сразу: группу он заполняет и сам.
const LOGGED_PIECE: u64 = 64 << 10;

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
    /// Файлов с версиями, их тронутых узлов и всего, что может остаться за
    /// версиями ([`crate::versions`]).
    kept: usize,
    copied: usize,
    held: usize,
    /// Страниц, на которые вырастут живые данные: остальные заменят прежние.
    net: usize,
}

impl Owed {
    fn add(&mut self, o: &Owed) {
        self.files += o.files;
        self.pages += o.pages;
        self.runs += o.runs;
        self.nodes += o.nodes;
        self.old += o.old;
        self.kept += o.kept;
        self.copied += o.copied;
        self.held += o.held;
        self.net += o.net;
    }

    fn sub(&mut self, o: &Owed) {
        self.files -= o.files;
        self.pages -= o.pages;
        self.runs -= o.runs;
        self.nodes -= o.nodes;
        self.old -= o.old;
        self.kept -= o.kept;
        self.copied -= o.copied;
        self.held -= o.held;
        self.net -= o.net;
    }

    /// Прогонов под данные: у почти полного тома они по странице, а
    /// заголовок — на каждые 16 страниц.
    pub(crate) fn takes(&self) -> usize {
        self.pages + self.heads()
    }

    /// На столько блоков вырастут живые данные.
    pub(crate) fn growth(&self) -> u64 {
        self.net as u64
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

    /// Новых блоков ради версий: узел, который держит версия, не правится,
    /// а переезжает, и сам остаётся в списке вместе со страницами. В голове
    /// могли ждать ещё [`DEAD_INLINE`] прогонов.
    pub(crate) fn apart(&self, limits: &MapLimits) -> usize {
        match self.kept {
            0 => 0,
            kept => self.copied + (self.held + DEAD_INLINE * kept).div_ceil(limits.dead) + kept,
        }
    }

    /// Образов в кольце, кроме деревьев AG и таблицы объектов; у файла с
    /// версиями — и первый узел списка, который дополняется.
    pub(crate) fn images(&self, limits: &MapLimits) -> usize {
        self.nodes + self.grown(limits) + self.files + self.apart(limits) + self.kept
    }

    pub(crate) fn records(&self, limits: &MapLimits) -> usize {
        self.takes() + self.grown(limits) + self.nodes + 3 * self.old + 2 * self.files + self.apart(limits)
    }

    /// Свободных блоков, вместе с ростом запаса деревьев AG.
    pub(crate) fn blocks(&self, limits: &MapLimits) -> u64 {
        if self.files == 0 {
            return 0;
        }
        let takes = self.takes() + self.grown(limits) + self.files + self.apart(limits);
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
    /// Время последней: ждать страницы могут долго, а изменён файл тогда.
    pub(crate) time: u64,
    /// Байты, которых нет и в кольце: начало → конец. Соседние промежутки —
    /// один.
    fresh: BTreeMap<u64, u64>,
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

/// Откуда байты, которым ждать.
enum Source {
    /// Запись программы.
    Write,
    /// Страницы самого файла переезжают в новую группу.
    Moved,
    /// Из кольца, при монтировании.
    Ring { time: u64, writes: u32 },
}

/// Байты одного файла, найденные в кольце при монтировании: позднее — поверх
/// раннего.
#[derive(Default)]
pub(crate) struct Logged {
    /// Начало → байты. Промежутки не соприкасаются.
    ranges: BTreeMap<u64, Vec<u8>>,
    time: u64,
    writes: u32,
}

impl Logged {
    pub(crate) fn lay(&mut self, off: u64, data: Vec<u8>, time: u64, writes: u32) {
        (self.time, self.writes) = (time, writes);
        let end = off + data.len() as u64;
        let mut start = off;
        let mut all = data;
        if let Some((&a, have)) = self.ranges.range_mut(..=off).next_back() {
            let (at, len) = ((off - a) as usize, have.len());
            if at + all.len() <= len {
                have[at..at + all.len()].copy_from_slice(&all);
                return;
            }
            if at <= len {
                let mut joined = self.ranges.remove(&a).expect("прогон найден");
                joined.truncate(at);
                joined.append(&mut all);
                (start, all) = (a, joined);
            }
        }
        while let Some((&b, _)) = self.ranges.range(start..=end).next() {
            let have = self.ranges.remove(&b).expect("прогон найден");
            all.extend_from_slice(have.get((end - b) as usize..).unwrap_or(&[]));
        }
        self.ranges.insert(start, all);
    }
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
    }

    /// Байты `[a, b)` — только в памяти.
    fn freshen(&mut self, mut a: u64, mut b: u64) {
        while let Some((&from, &to)) = self.fresh.range(..=b).next_back().filter(|(_, &to)| to >= a) {
            self.fresh.remove(&from);
            (a, b) = (a.min(from), b.max(to));
        }
        self.fresh.insert(a, b);
    }

    fn fresh_bytes(&self) -> usize {
        self.fresh.iter().map(|(a, b)| (b - a) as usize).sum()
    }

    /// Байты, которых нет в кольце, с их местом в файле.
    fn fresh_pieces(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.fresh.iter().flat_map(move |(&a, &b)| {
            let mut at = a;
            core::iter::from_fn(move || {
                let (&page, run) = self.runs.range(..=at / PAGE).next_back().filter(|_| at < b)?;
                let (from, to) = (at, b.min(page * PAGE + run.len() as u64));
                at = to;
                Some((from, &run[(from - page * PAGE) as usize..(to - page * PAGE) as usize]))
            })
        })
    }

    /// Страница ждёт здесь.
    pub(crate) fn holds(&self, page: u64) -> bool {
        self.run_of(page).is_some()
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
        self.changeable(oid)?;
        self.keep_if_due(oid)?;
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
        let mut verdict = self.try_accept(oid, off, data, Source::Write)?;
        if matches!(verdict, Verdict::NoRoom) {
            self.settle_all()?;
            if self.worth_checkpoint() {
                self.checkpoint(SB_DIRTY)?;
            }
            verdict = self.try_accept(oid, off, data, Source::Write)?;
        }
        Ok(matches!(verdict, Verdict::Accepted))
    }

    /// Checkpoint освободит столько, что следующий понадобится не скоро. Без
    /// него ждущему доставалось бы всё меньше места, а группам — страниц.
    fn worth_checkpoint(&self) -> bool {
        let ring = self.log.used() + self.log.free();
        self.log.used() > ring / 4 || self.alloc.held_blocks() > (self.alloc.data_blocks() / 2).max(AG_RESERVE_BLOCKS)
    }

    fn try_accept(&mut self, oid: u64, off: u64, data: &[u8], source: Source) -> HlfsResult<Verdict> {
        let hr = self.load_head(&self.entry_of(oid)?)?;
        let odd = matches!(&*hr, HeadRef::Full(h) if !h.crooked.is_empty());
        let size = self.pending.get(&oid).map_or(hr.size(), |p| p.size);
        let end = off.saturating_add(data.len() as u64);
        if hr.kind() != KIND_FILE || odd || off > size || end > MAX_FILE_BYTES {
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
        }
        // Файл может дорасти и внутри страницы, которая уже ждёт.
        let grows = end > hr.size();
        if !missing.is_empty() || grows && self.pending.get(&oid).is_some_and(|p| !p.grows) {
            let more = self.more(oid, &hr, &missing, grows)?;
            // Верхняя граница: сколько надо на самом деле, решит запись сразу.
            if matches!(source, Source::Write) && !self.may_grow(more.owed.net as u64) {
                return Ok(Verdict::Direct);
            }
            // Байтам из кольца место обещали до обрыва.
            if !self.charge(oid, size, more, matches!(source, Source::Ring { .. })) {
                return Ok(Verdict::NoRoom);
            }
        }
        let p = self.pending.get_mut(&oid).expect("учтён");
        let bytes = p.bytes;
        p.put(off, data, &edges);
        p.grows |= grows;
        self.pending_bytes += p.bytes - bytes;
        match source {
            Source::Write => {
                (p.writes, p.time) = (p.writes.wrapping_add(1), self.wall_ns);
                p.freshen(off, end);
                self.note_fresh(oid, self.wall_ns);
            }
            Source::Moved => {}
            Source::Ring { time, writes } => (p.writes, p.time) = (writes, time),
        }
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
        let lost: u64 = if hr.pinned() { 0 } else { more.hits.iter().map(|hit| hit.2).sum() };
        more.owed.net = more.owed.pages - lost as usize;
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
        if hr.ver_last() != 0 {
            // Версию могут удалить раньше, чем это ляжет на диск: место
            // обещано и на освобождение, и на список.
            (more.owed.kept, more.owed.copied) = (more.owed.files, more.owed.nodes);
            more.owed.held = more.owed.nodes + more.owed.old;
        }
        Ok(more)
    }

    /// Прежние экстенты страниц `[a, b)` и узлы до них; возвращает, сколько
    /// экстентов.
    fn look_at(&mut self, map: &Map<'_>, (a, b): (u64, u64), more: &mut More) -> HlfsResult<usize> {
        if a >= b {
            return Ok(0);
        }
        let found = self.extents_in(map, a, b)?;
        more.nodes.extend(found.nodes.iter().map(|n| n.0));
        for (page, e) in &found.extents {
            if let Place::Group { lba, at, total, .. } = e.place {
                more.old.push(self.alloc.ag_of(at));
                more.hits.push((lba, total, (page + u64::from(e.pages)).min(b) - (*page).max(a)));
            }
        }
        Ok(found.extents.len())
    }

    /// У файла есть байты, которых нет в кольце; первые из них — с `born`.
    fn note_fresh(&mut self, oid: u64, born: u64) {
        if self.fresh.is_empty() {
            self.fresh_born = born;
        }
        self.fresh.insert(oid);
    }

    /// Обещать место; `false` — его нет, и ничего не изменилось. `always` —
    /// обещать и тогда.
    fn charge(&mut self, oid: u64, size: u64, more: More, always: bool) -> bool {
        self.owed.add(&more.owed);
        more.old.iter().for_each(|&ag| self.alloc.owe(ag, 1));
        if !always && !self.owed_fits() {
            self.owed.sub(&more.owed);
            more.old.iter().for_each(|&ag| self.alloc.owe(ag, -1));
            return false;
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
        let (free, total) = (self.alloc.data_blocks() + self.alloc.held_blocks() + self.yielding(), self.alloc.total_blocks());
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
            let mut parts = Vec::new();
            for entry in &group.entries {
                let a = entry.logical_off / PAGE;
                let Ok(found) = self.extents_in(&hr.map(), a, a + entry.pages()) else { break };
                let here = found.extents.iter().filter(|(_, e)| e.lba() == lba && e.born > hr.ver_last());
                parts.extend(here.map(|(page, e)| ((*page).max(a), (page + u64::from(e.pages)).min(a + entry.pages()))));
            }
            // Страницу, которую держит версия, переезд не освободит, а с
            // нею останется и заголовок.
            let live = self.alloc.group(lba).unwrap_or(total.into());
            if hr.ver_last() != 0 && parts.iter().map(|(from, to)| to - from).sum::<u64>() < live {
                continue;
            }
            for (from, to) in parts {
                for (from, to) in self.pending[&oid].missing(from, to) {
                    let mut bytes = alloc::vec![0; ((to * PAGE).min(hr.size()) - from * PAGE) as usize];
                    let moved = self.read_stored(oid, from * PAGE, &mut bytes).and_then(|()| self.try_accept(oid, from * PAGE, &bytes, Source::Moved));
                    if !matches!(moved, Ok(Verdict::Accepted)) {
                        return;
                    }
                }
            }
        }
    }

    /// Снять файл с ожидания вместе с обещанным ему местом.
    fn unpend(&mut self, oid: u64) -> Option<Pending> {
        let p = self.pending.remove(&oid)?;
        self.fresh.remove(&oid);
        self.pending_bytes -= p.bytes;
        self.owed.sub(&p.owed);
        p.old.iter().for_each(|(&ag, &n)| self.alloc.owe(ag, -(n as isize)));
        Some(p)
    }

    /// Байты файла в кольце больше не нужны: они на местах, или места им
    /// уже не будет. Запись об этом — в той же транзакции, что и правка,
    /// после которой это так.
    fn unlog(&mut self, oid: u64) {
        if self.logged.remove(&oid) {
            let open = &mut self.log.open;
            if open.is_empty() {
                open.born_ns = self.wall_ns;
            }
            open.settled.insert(oid);
        }
    }

    fn is_file(&self, oid: u64) -> bool {
        self.obj_index(oid).is_some_and(|i| self.objs[i].kind == KIND_FILE as u8)
    }

    /// Ждущее файла — в открытую транзакцию: целиком (`whole`) или без
    /// остатка дописываний за последней границей кластера.
    fn flush(&mut self, oid: u64, whole: bool) -> HlfsResult<()> {
        let born = self.fresh_born;
        let p = self.unpend(oid).filter(|_| self.is_file(oid));
        let Some(mut p) = p else {
            // Объекта больше нет или байты из кольца не на что было наложить.
            self.unlog(oid);
            return Ok(());
        };
        // Для того, что вернётся в ожидание.
        let mut again = Pending {
            size: p.size, writes: p.writes, time: p.time, grows: true, owed: p.owed,
            fresh: core::mem::take(&mut p.fresh), nodes: core::mem::take(&mut p.nodes), old: core::mem::take(&mut p.old),
            ..Pending::default()
        };
        let (size, time, grows) = (p.size, p.time, p.grows);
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
        let r = self.write_pieces(oid, &pieces, time);
        self.settling = outer;
        let kept = match &r {
            Ok(()) => {
                if !again.fresh.is_empty() {
                    self.log.open.born_ns = match (self.log.open.born_ns, born) {
                        (0, born) | (born, 0) => born,
                        (a, b) => a.min(b),
                    };
                }
                self.note_content(oid);
                self.unlog(oid);
                rest.map(|(page, run)| {
                    // Остатка в кольце теперь тоже нет.
                    again.fresh = BTreeMap::from([(page * PAGE, page * PAGE + run.len() as u64)]);
                    again.writes = 0;
                    alloc::vec![(page, run)]
                })
            }
            // Карта файла испорчена: этих байт на диске не будет.
            Err(HlfsError::Corrupt(_)) => {
                self.dropped += 1;
                self.unlog(oid);
                None
            }
            // Их уже приняли: ждут дальше.
            Err(_) => Some(runs.into_iter().chain(rest).collect()),
        };
        if let Some(runs) = kept {
            if !again.fresh.is_empty() {
                self.note_fresh(oid, born);
            }
            self.pend_again(oid, runs, again);
        }
        r
    }

    /// Вернуть в ожидание то, что на диск не легло. Место ему уже обещали:
    /// сколько надо теперь, скажет карта, а не прочлась она — остаётся
    /// прежнее обещание.
    fn pend_again(&mut self, oid: u64, runs: Vec<(u64, Vec<u8>)>, mut p: Pending) {
        let ranges: Vec<(u64, u64)> = runs.iter().map(|(p, r)| (*p, p + pages_of(r.len() as u64))).collect();
        let hr = self.entry_of(oid).and_then(|oe| self.load_head(&oe));
        if let Ok(more) = hr.and_then(|hr| self.more(oid, &hr, &ranges, true)) {
            p.owed = more.owed;
            p.nodes = more.nodes.into_iter().collect();
            p.old.clear();
            more.old.iter().for_each(|&ag| *p.old.entry(ag).or_default() += 1);
        }
        self.owed.add(&p.owed);
        p.old.iter().for_each(|(&ag, &n)| self.alloc.owe(ag, n as isize));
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
    /// пропавшее записано в `lost`. Файл, чьи байты все уже в кольце, ждёт и
    /// закрытым: мелкие файлы с `fsync` лягут на места вместе, а временный
    /// или заменённый до того — никогда.
    pub fn release(&mut self, oid: u64) {
        self.closed(oid);
        if !self.pending.contains_key(&oid) {
            return;
        }
        let safe = self.logged.contains(&oid) && !self.fresh.contains(&oid);
        if safe && self.logged.len() < LOGGED_FILES {
            return;
        }
        let all: Vec<u64> = if safe { self.logged.iter().copied().collect() } else { alloc::vec![oid] };
        let _ = all.into_iter().try_for_each(|oid| self.flush_noted(oid)).and_then(|()| self.settle_log());
    }

    /// Файл закрыли, а носитель занят: следующая правка — уже другой сеанс
    /// ([`Volume::keep_if_due`]), остальное заберёт фиксация.
    pub fn closed(&mut self, oid: u64) {
        self.sessions.remove(&oid);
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
        if self.pending.contains_key(&oid) || self.logged.contains(&oid) {
            self.flush(oid, true)?;
            self.settle_log()?;
        }
        self.told(Some(oid))
    }

    /// Всё, что ждёт, — в открытую транзакцию.
    pub fn settle_all(&mut self) -> HlfsResult<()> {
        let outer = core::mem::replace(&mut self.settling, true);
        let oids: Vec<u64> = self.pending.keys().chain(&self.logged).copied().collect();
        let r = oids.into_iter().try_for_each(|oid| self.flush_noted(oid));
        self.settling = outer;
        r
    }

    // ---- Байты в кольце --------------------------------------------------------

    /// Перед фиксацией: крупное — на места, а мелкое останется ждать, и его
    /// байты заберёт [`Volume::send_open`]. Обещанное место в кольце после
    /// этого обязано остаться; не останется — на места уходит всё.
    pub(crate) fn make_ready(&mut self) -> HlfsResult<()> {
        let mut small = Vec::new();
        for oid in self.fresh.iter().copied().collect::<Vec<_>>() {
            let p = &self.pending[&oid];
            if !self.is_file(oid) || p.fresh.iter().any(|(a, b)| b - a > LOGGED_PIECE) {
                self.flush_noted(oid)?;
            } else {
                small.push((p.fresh_bytes(), oid));
            }
        }
        small.sort_unstable();
        let mut total: usize = small.iter().map(|s| s.0).sum();
        while total > self.logged_max {
            let (bytes, oid) = small.pop().expect("из них и сумма");
            self.flush_noted(oid)?;
            total -= bytes;
        }
        if !(self.pending.is_empty() && self.logged.is_empty() || self.sends()) {
            self.settle_all()?;
        }
        Ok(())
    }

    /// Открытая транзакция с байтами ждущего поместится в кольцо, и после
    /// неё там останется всё обещанное.
    fn sends(&self) -> bool {
        let bytes = self.fresh.iter().flat_map(|oid| self.pending[oid].fresh_pieces()).map(|(_, b)| BYTES_HDR + b.len()).sum();
        let [images, trees, records] = self.coming();
        let later = Open::default().ring_blocks(images + trees, records, 0) + self.undo_room().1;
        self.log.open.ring_blocks(0, 0, bytes) + later <= self.log.free()
    }

    /// Байты, которых в кольце ещё нет, — в поток транзакции.
    pub(crate) fn pack_fresh(&self, stream: &mut Vec<u8>) {
        for &oid in &self.fresh {
            let p = &self.pending[&oid];
            for (off, data) in p.fresh_pieces() {
                Record::Bytes { oid, off, time: p.time, writes: p.writes, data: data.to_vec() }.pack(stream);
            }
        }
    }

    /// Поток такой транзакции похож на заголовок другой.
    pub(crate) fn poses(&self, stream: &[u8]) -> bool {
        !self.fresh.is_empty() && poses(stream)
    }

    /// Транзакция с этими байтами записана в кольцо.
    pub(crate) fn fresh_sent(&mut self) {
        for oid in core::mem::take(&mut self.fresh) {
            let p = self.pending.get_mut(&oid).expect("ждёт");
            self.log.bytes += p.fresh_bytes() as u64;
            p.fresh.clear();
            self.logged.insert(oid);
        }
    }

    /// Файлов, чьи байты лежат в кольце, а не на местах, и сколько байт у
    /// них ждёт в памяти.
    pub fn waiting_in_ring(&self) -> (usize, usize) {
        (self.logged.len(), self.logged.iter().filter_map(|oid| self.pending.get(oid)).map(|p| p.bytes).sum())
    }

    /// Обещанное ждущим не больше того, что есть (для тестов).
    #[doc(hidden)]
    pub fn promise_holds(&self) -> bool {
        self.owed.files == 0 || self.owed_fits()
    }

    /// То же после обрыва посреди операции: запаса [`Self::undo_room`] может
    /// не быть, его и вернул бы checkpoint, до которого не дошло.
    #[doc(hidden)]
    pub fn promise_holds_after_a_cut(&self) -> bool {
        self.owed_fits_beside((0, 0))
    }

    /// Байты, найденные в кольце при монтировании, снова ждут. На носитель
    /// ничего не пишется, но края страниц читаются с него: на испорченную
    /// страницу или карту байты не наложить, и об этом узнает тот, кто
    /// спросит о файле. Ошибка устройства — не порча: том не монтируется, и
    /// байты остаются в кольце.
    pub(crate) fn recall(&mut self, oid: u64, logged: Logged) -> HlfsResult<()> {
        if !self.is_file(oid) {
            return Ok(());
        }
        // Даже если наложить нечего: в кольце они есть, пока их не отменят.
        self.logged.insert(oid);
        let mut lost = None;
        let time = match self.stat_stored(oid) {
            Ok(st) => logged.time.max(st.mtime),
            Err(HlfsError::Corrupt(_)) => logged.time,
            Err(e) => return Err(e),
        };
        for (off, data) in &logged.ranges {
            if let Err(e) = self.recall_range(oid, *off, data, time, logged.writes) {
                if !matches!(e, HlfsError::Corrupt(_)) {
                    return Err(e);
                }
                // Испорчена одна страница: остальные — на место.
                let mut at = 0;
                while at < data.len() {
                    let n = (BLK - (*off as usize + at) % BLK).min(data.len() - at);
                    match self.recall_range(oid, off + at as u64, &data[at..at + n], time, logged.writes) {
                        Err(HlfsError::Corrupt(_)) | Ok(()) => at += n,
                        r => return r,
                    }
                }
                lost = lost.or(Some(e));
            }
        }
        if let Some(e) = lost {
            self.lost.insert(oid, e);
            self.losses += 1;
        }
        self.index.note_write(oid);
        Ok(())
    }

    fn recall_range(&mut self, oid: u64, off: u64, data: &[u8], time: u64, writes: u32) -> HlfsResult<()> {
        match self.try_accept(oid, off, data, Source::Ring { time, writes })? {
            Verdict::Accepted => Ok(()),
            _ => Err(HlfsError::Corrupt(alloc::format!("obj {oid}: байты из журнала с {off} не на что наложить"))),
        }
    }

    /// Ждущее удалённого объекта больше никому не нужно.
    pub(crate) fn drop_pending(&mut self, oid: u64) {
        self.unpend(oid);
        self.unlog(oid);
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
